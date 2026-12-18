# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""oaf-api#228: two-factor enrolment, the login challenge and step-up, on a real database.

The contract suite's names for this ticket run in ``tests/contract/test_m01_real.py``. This file
holds what that suite does not reach: the two definers' refusals, the attempt's lifetime, the
copy-forward on rotation, the routes over HTTP and the one test oaf-api#15 wrote itself,
``test_totp_accepts_previous_step_once_and_refuses_two_steps_back``.
"""

import base64
import hashlib
import time
import uuid
from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

import httpx2 as httpx
import psycopg
import pytest
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import to_uuid
from pydantic import SecretBytes, SecretStr

from oaf_api.auth_app import create_auth_app
from oaf_api.m01_identity import totp
from oaf_api.m01_identity.accounts import SecondFactorChallenge
from oaf_api.settings import Settings
from tests.m01.harness import PASSWORD, UI_ORIGIN, RealM01Harness

GUARD = {"Origin": UI_ORIGIN, "X-OAF-Auth": "1"}


async def code_of(step: Any) -> str | None:
    try:
        await step
    except ApiError as exc:
        return exc.code
    return None


def sha(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def db_step(harness: RealM01Harness) -> int:
    row = harness.su.execute("SELECT now()").fetchone()
    assert row is not None
    return totp.step_at(row[0])


def away_from_a_step_boundary() -> None:
    """Sleep past the next step boundary when one is under four seconds away, so a test that
    computes "the current step" does not watch it change before the service reads it."""
    remaining = totp.STEP_SECONDS - (time.time() % totp.STEP_SECONDS)
    if remaining < 4:
        time.sleep(remaining + 0.2)


def client(harness: RealM01Harness) -> httpx.AsyncClient:
    app = create_auth_app(
        Settings(allowed_origins=[UI_ORIGIN]),
        sessions=harness.sessions,
        accounts=harness.accounts,
        two_factor=harness.two_factor,
    )
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="https://api.example.com"
    )


def cookie_header(refresh: SecretStr) -> str:
    # The harness's recorded API origin is HTTPS, so the cookie carries the __Secure- name.
    return f"__Secure-oaf_refresh={refresh.get_secret_value()}"


# --- the test oaf-api#15 wrote ---------------------------------------------------------------


@dataclass
class Clock:
    step: int


@dataclass
class Outcome:
    ok: bool
    error_code: str | None


class Auth:
    """``auth.second_factor(code)`` of oaf-api#15: a fresh password login for one enrolled user,
    then ``completeSecondFactor`` with ``code``."""

    def __init__(self, harness: RealM01Harness, email: str) -> None:
        self.harness = harness
        self.email = email

    async def second_factor(self, code: str) -> Outcome:
        first = await self.harness.login_with_password(self.email, PASSWORD)
        assert first.attempt_id is not None
        try:
            await self.harness.complete_second_factor(first.attempt_id, code)
        except ApiError as exc:
            return Outcome(False, exc.code)
        return Outcome(True, None)


@pytest.fixture
async def auth(harness: RealM01Harness) -> AsyncIterator[Auth]:
    await harness.user("ana@example.com", two_factor=True)
    await harness.member("ana@example.com", "A", "viewer")
    yield Auth(harness, "ana@example.com")


@pytest.fixture
def clock(harness: RealM01Harness) -> Clock:
    away_from_a_step_boundary()
    return Clock(step=db_step(harness))


@pytest.fixture
async def fresh_auth(harness: RealM01Harness) -> AsyncIterator[Auth]:
    """A second enrolled user who has never spent a step."""
    await harness.user("bo@example.com", two_factor=True)
    await harness.member("bo@example.com", "A", "viewer")
    yield Auth(harness, "bo@example.com")


@pytest.fixture
def code_for(harness: RealM01Harness) -> Any:
    def code(step: int, email: str = "ana@example.com") -> str:
        return totp.code_for_step(SecretBytes(harness.seeds[email]), step)

    return code


async def test_totp_accepts_previous_step_once_and_refuses_two_steps_back(
    auth: Auth, fresh_auth: Auth, clock: Clock, code_for: Any
) -> None:
    """oaf-api#15 as written, against ``completeSecondFactor``: ruling 7's ±1 window admits a phone
    a step slow once, the guard refuses the same step again, and two steps back is outside.

    Two steps back is presented by a user who has spent no step. Presented by ana it would prove
    nothing about the window: her guard is already at ``step - 1``, so the replay guard refuses
    ``step - 2`` whatever the window is, and widening the window to ±2 would stay green."""
    assert (await auth.second_factor(code_for(clock.step - 1))).ok
    assert (
        await auth.second_factor(code_for(clock.step - 1))
    ).error_code == "auth.second_factor_invalid"
    assert (
        await fresh_auth.second_factor(code_for(clock.step - 2, "bo@example.com"))
    ).error_code == "auth.second_factor_invalid"
    # And bo is otherwise admitted, so the refusal above was the window and not bo's account.
    assert (await fresh_auth.second_factor(code_for(clock.step, "bo@example.com"))).ok


# --- the login challenge -----------------------------------------------------------------------


async def test_complete_second_factor_records_the_factor_on_the_new_family(
    harness: RealM01Harness,
) -> None:
    await harness.user("op@example.com", operator=True, two_factor=True)
    await harness.member("op@example.com", "A", "viewer")
    first = await harness.login_with_password("op@example.com", PASSWORD)
    assert first.attempt_id is not None
    session = await harness.complete_second_factor(first.attempt_id, harness.totp("op@example.com"))
    row = harness.su.execute(
        "SELECT second_factor_at IS NOT NULL, second_factor_method, auth_method "
        "FROM m01_identity.refresh_tokens WHERE hash = %s",
        (sha(session.refresh_token.get_secret_value()),),
    ).fetchone()
    assert row == (True, "totp", "password")
    # So the operator gate passes straight after the login, with no separate step-up.
    await harness.require_operator(session)


async def test_an_attempt_is_single_use_and_a_wrong_code_does_not_spend_it(
    harness: RealM01Harness,
) -> None:
    await harness.user("ana@example.com", two_factor=True)
    await harness.member("ana@example.com", "A", "viewer")
    away_from_a_step_boundary()
    first = await harness.login_with_password("ana@example.com", PASSWORD)
    assert first.attempt_id is not None
    good = harness.totp("ana@example.com")
    wrong = "000000" if good != "000000" else "111111"
    wrong_try = harness.complete_second_factor(first.attempt_id, wrong)
    assert await code_of(wrong_try) == "auth.second_factor_invalid"
    await harness.complete_second_factor(first.attempt_id, good)  # still usable after a wrong code
    await harness.advance(timedelta(seconds=30))
    again = harness.complete_second_factor(first.attempt_id, harness.totp("ana@example.com"))
    assert await code_of(again) == "auth.token_expired"


async def test_an_expired_or_unknown_attempt_answers_as_a_consumed_one(
    harness: RealM01Harness,
) -> None:
    await harness.user("ana@example.com", two_factor=True)
    await harness.member("ana@example.com", "A", "viewer")
    first = await harness.login_with_password("ana@example.com", PASSWORD)
    assert first.attempt_id is not None
    stored = harness.su.execute(
        "SELECT expires_at - created_at FROM m01_identity.second_factor_attempts"
    ).fetchone()
    assert stored is not None and stored[0] == timedelta(minutes=5)
    harness.su.execute(
        "UPDATE m01_identity.second_factor_attempts SET expires_at = now() - interval '1 second'"
    )
    code = harness.totp("ana@example.com")
    expired = harness.complete_second_factor(first.attempt_id, code)
    assert await code_of(expired) == "auth.token_expired"
    unknown = harness.complete_second_factor("not-an-attempt", code)
    assert await code_of(unknown) == "auth.token_expired"
    too_long = harness.complete_second_factor("a" * 600, code)
    assert await code_of(too_long) == "auth.token_expired"


async def test_a_disabled_user_cannot_complete_an_attempt(harness: RealM01Harness) -> None:
    await harness.user("ana@example.com", two_factor=True)
    await harness.member("ana@example.com", "A", "viewer")
    first = await harness.login_with_password("ana@example.com", PASSWORD)
    assert first.attempt_id is not None
    harness.su.execute("UPDATE m01_identity.users SET disabled_at = now()")
    refused = harness.complete_second_factor(first.attempt_id, harness.totp("ana@example.com"))
    assert await code_of(refused) == "auth.token_expired"


async def test_password_login_over_http_answers_the_challenge_and_sets_no_cookie(
    harness: RealM01Harness,
) -> None:
    await harness.user("ana@example.com", two_factor=True)
    await harness.member("ana@example.com", "A", "viewer")
    async with client(harness) as http:
        first = await http.post(
            "/v1/auth/login/password",
            headers=GUARD,
            json={"email": "ana@example.com", "password": PASSWORD},
        )
        assert first.status_code == 200
        body = first.json()
        assert body["second_factor_required"] is True and "access_token" not in body
        assert "set-cookie" not in first.headers
        second = await http.post(
            "/v1/auth/login/second-factor",
            headers=GUARD,
            json={"attempt_id": body["attempt_id"], "code": harness.totp("ana@example.com")},
        )
    assert second.status_code == 200, second.text
    assert second.json()["access_token"]
    assert "__Secure-oaf_refresh=" in second.headers["set-cookie"]


# --- the definers ------------------------------------------------------------------------------


def session_of(harness: RealM01Harness, digest: str | None) -> list[tuple[Any, ...]]:
    with psycopg.connect(harness.install.url("oaf_auth", harness.database)) as conn:
        return conn.execute("SELECT * FROM oaf.session_of(%s)", (digest,)).fetchall()


async def test_session_of_answers_a_live_session_and_nothing_else(
    harness: RealM01Harness,
) -> None:
    await harness.member("ana@example.com", "A", "viewer")
    session = await harness.login("ana@example.com")
    digest = sha(session.access_token.get_secret_value())
    rows = session_of(harness, digest)
    assert len(rows) == 1
    family = harness.su.execute(
        "SELECT family_id FROM m01_identity.refresh_tokens WHERE hash = %s",
        (sha(session.refresh_token.get_secret_value()),),
    ).fetchone()
    assert family is not None and rows[0][1] == family[0]
    assert rows[0][2] == to_uuid(harness.tenant("A"), "ten")
    # NULL, unknown, a non-session credential: no row, and no error.
    assert session_of(harness, None) == []
    assert session_of(harness, "0" * 64) == []
    ctx = await harness.context("A", "api_key", "viewer")
    key_hash = ctx.credential_hash.get_secret_value()
    assert session_of(harness, key_hash) == []
    # Expired, then revoked.
    harness.su.execute(
        "UPDATE oaf.credentials SET expires_at = now() - interval '1 second' WHERE hash = %s",
        (digest,),
    )
    assert session_of(harness, digest) == []
    harness.su.execute(
        "UPDATE oaf.credentials SET expires_at = now() + interval '1 minute', revoked = true "
        "WHERE hash = %s",
        (digest,),
    )
    assert session_of(harness, digest) == []


async def test_session_of_refuses_a_restore_session(harness: RealM01Harness) -> None:
    await harness.member("ana@example.com", "A", "viewer")
    session = await harness.login("ana@example.com")
    digest = sha(session.access_token.get_secret_value())
    harness.su.execute(
        "UPDATE oaf.credentials SET auth_method = 'restore' WHERE hash = %s", (digest,)
    )
    assert session_of(harness, digest) == []


@pytest.mark.parametrize("role", ["oaf_app", "oaf_worker"])
async def test_only_oaf_auth_may_call_either_definer(harness: RealM01Harness, role: str) -> None:
    with psycopg.connect(harness.install.url(role, harness.database)) as conn:
        for call in (
            "SELECT * FROM oaf.session_of(NULL)",
            "SELECT * FROM oaf.tenant_two_factor_policy(NULL)",
        ):
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                conn.execute(call)
            conn.rollback()


@pytest.mark.parametrize("role", ["oaf_auth", "oaf_worker"])
async def test_only_oaf_app_may_ask_whether_a_session_must_enrol(
    harness: RealM01Harness, role: str
) -> None:
    """oaf-api#91's definer is the resolver's, and the resolver runs as ``oaf_app``.

    ``oaf-auth`` is given no grant on it on purpose: its own gate answers a **refresh family**, and
    a cookie-authenticated request carries no credential hash for this body to read, so a grant
    here would be a privilege nothing can use. Asked outside any scoped transaction -- no hash, no
    tenant -- the answer is ``false``, which is the whole of what a caller with no live session can
    learn from it.
    """
    with psycopg.connect(harness.install.url(role, harness.database)) as conn:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("SELECT oaf.current_session_enrolment_required()")
    with psycopg.connect(harness.install.url("oaf_app", harness.database)) as conn:
        assert conn.execute("SELECT oaf.current_session_enrolment_required()").fetchone() == (
            False,
        )


async def test_the_policy_answers_only_for_the_presenting_users_own_live_membership(
    harness: RealM01Harness,
) -> None:
    """The presenting user's membership in an active tenant, or in a suspended one that user owns
    (m01_identity/0017, PR #272 ruling); nothing for another user's tenant, a suspended tenant the
    user does not own, or a deleted one.

    Ana is enrolled, so a tenant that requires a factor asks her to step up; which of the two
    refusals an unenrolled user gets is ``test_sessions.py``'s (oaf-api#91). What this test is
    about is which tenants the policy answers for at all.
    """
    await harness.user("ana@example.com", two_factor=True)
    await harness.member("ana@example.com", "A", "viewer")
    await harness.member("ana@example.com", "T", "viewer")
    await harness.member("ana@example.com", "P", "owner")
    await harness.member("bo@example.com", "X", "owner")
    await harness.set_tenant("T", require_two_factor=True)
    await harness.set_tenant("P", is_publisher=True)
    await harness.set_tenant("X", is_publisher=True, require_two_factor=True)
    session = await harness.login("ana@example.com", tenant="A")
    access = session.access_token
    policy = harness.sessions.require_target_factor
    ana = to_uuid((await harness.resolve(session)).actor.id, "usr")

    async def gate(label: str) -> str | None:
        return await code_of(
            policy(
                access,
                user_id=ana,
                tenant_id=to_uuid(harness.tenant(label), "ten"),
                family_has_factor=False,
            )
        )

    assert await gate("A") is None
    assert await gate("T") == "auth.step_up_required"  # require_two_factor, read past the wall
    assert await gate("P") == "auth.step_up_required"  # publisher owner
    assert await gate("X") == "auth.membership_not_found"  # bo's tenant: no answer about it
    # A factor on the family passes the gate wherever one is required.
    allowed = policy(
        access,
        user_id=ana,
        tenant_id=to_uuid(harness.tenant("P"), "ten"),
        family_has_factor=True,
    )
    assert await code_of(allowed) is None
    await harness.set_tenant("T", state="suspended")
    assert await gate("T") == "auth.membership_not_found"  # suspended, and ana is only a viewer
    await harness.set_tenant("P", state="suspended")
    assert await gate("P") == "auth.step_up_required"  # suspended, ana owns it: still answered
    await harness.set_tenant("P", state="deleted")
    assert await gate("P") == "auth.membership_not_found"  # deleted: no answer even for its owner


# --- enrolment, removal, step-up ---------------------------------------------------------------


async def test_a_second_start_replaces_the_pending_seed_and_stales_the_first_id(
    harness: RealM01Harness,
) -> None:
    await harness.member("ana@example.com", "A", "viewer")
    session = await harness.login("ana@example.com")
    away_from_a_step_boundary()
    first = await harness.start_two_factor(session)
    first_code = harness.totp("ana@example.com")
    second = await harness.start_two_factor(session)
    assert first != second
    stale = harness.confirm_two_factor(session, first, harness.totp("ana@example.com"))
    assert await code_of(stale) == "auth.second_factor_invalid"
    if first_code != harness.totp("ana@example.com"):  # two random seeds agree 1 time in 10^6
        old_seed = harness.confirm_two_factor(session, second, first_code)
        assert await code_of(old_seed) == "auth.second_factor_invalid"
    await harness.confirm_two_factor(session, second, harness.totp("ana@example.com"))
    assert (await harness.current_user(session))["two_factor_enrolled"]
    again = harness.start_two_factor(session)
    assert await code_of(again) == "auth.two_factor_already_enrolled"


async def test_the_state_says_pending_without_re_sending_the_seed(
    harness: RealM01Harness,
) -> None:
    await harness.member("ana@example.com", "A", "viewer")
    session = await harness.login("ana@example.com")
    nothing = await harness.two_factor.state(session.access_token)
    assert (nothing.enrolled, nothing.pending) == (False, False)
    enrollment = await harness.start_two_factor(session)
    pending = await harness.two_factor.state(session.access_token)
    assert (pending.enrolled, pending.pending) == (False, True)
    # Reading the state replaces nothing: the first id still confirms.
    await harness.confirm_two_factor(session, enrollment, harness.totp("ana@example.com"))
    enrolled = await harness.two_factor.state(session.access_token)
    assert (enrolled.enrolled, enrolled.pending) == (True, False)


async def test_cancel_drops_a_pending_seed_and_never_an_enrolled_one(
    harness: RealM01Harness,
) -> None:
    await harness.member("ana@example.com", "A", "viewer")
    session = await harness.login("ana@example.com")
    await harness.two_factor.cancel_enrollment(session.access_token)  # nothing pending: no error
    away_from_a_step_boundary()
    first = await harness.start_two_factor(session)
    await harness.two_factor.cancel_enrollment(session.access_token)
    state = await harness.two_factor.state(session.access_token)
    assert (state.enrolled, state.pending) == (False, False)
    stale = harness.confirm_two_factor(session, first, harness.totp("ana@example.com"))
    assert await code_of(stale) == "auth.second_factor_invalid"
    second = await harness.start_two_factor(session)
    await harness.confirm_two_factor(session, second, harness.totp("ana@example.com"))
    refused = harness.two_factor.cancel_enrollment(session.access_token)
    assert await code_of(refused) == "auth.two_factor_already_enrolled"
    assert (await harness.two_factor.state(session.access_token)).enrolled
    assert (await harness.current_user(session))["two_factor_enrolled"]


async def test_cancel_keeps_an_open_wrong_code_count(harness: RealM01Harness) -> None:
    """The pending row carries the per-user wrong-code count, which a start keeps: cancelling while
    that count is open would let cancel-and-start reset it, so the cancel is refused as a
    confirmation would be, and the row and its count stay until the window closes."""
    await harness.member("ana@example.com", "A", "viewer")
    session = await harness.login("ana@example.com")
    away_from_a_step_boundary()
    enrollment = await harness.start_two_factor(session)
    wrong = harness.confirm_two_factor(session, enrollment, wrong_code(harness, "ana@example.com"))
    assert await code_of(wrong) == INVALID
    kept = harness.two_factor.cancel_enrollment(session.access_token)
    assert await code_of(kept) == INVALID
    row = factor_row(harness, "ana@example.com")
    assert row is not None and row[0] == 1 and row[3] is False  # still pending, still counted
    assert (await harness.two_factor.state(session.access_token)).pending
    # The count's window, closed by hand: then the cancel drops the setup.
    harness.su.execute(
        "UPDATE m01_identity.two_factor SET failures_since = now() - interval '16 minutes'"
    )
    await harness.two_factor.cancel_enrollment(session.access_token)
    assert factor_row(harness, "ana@example.com") is None


async def test_state_and_cancel_need_a_live_session(harness: RealM01Harness) -> None:
    await harness.member("ana@example.com", "A", "viewer")
    session = await harness.login("ana@example.com")
    await harness.start_two_factor(session)
    await harness.logout(session)
    assert await code_of(harness.two_factor.state(session.access_token)) == "auth.unauthenticated"
    cancelled = harness.two_factor.cancel_enrollment(session.access_token)
    assert await code_of(cancelled) == "auth.unauthenticated"
    row = harness.su.execute("SELECT enrolled_at FROM m01_identity.two_factor").fetchone()
    assert row is not None and row[0] is None  # still pending: the logout cancelled nothing


async def test_confirmation_records_the_factor_on_the_callers_family_only(
    harness: RealM01Harness,
) -> None:
    await harness.member("ana@example.com", "A", "viewer")
    other = await harness.login("ana@example.com")
    session = await harness.login("ana@example.com")
    enrollment = await harness.start_two_factor(session)
    await harness.confirm_two_factor(session, enrollment, harness.totp("ana@example.com"))

    def factor(s: Any) -> Any:
        row = harness.su.execute(
            "SELECT second_factor_method FROM m01_identity.refresh_tokens WHERE hash = %s",
            (sha(s.refresh_token.get_secret_value()),),
        ).fetchone()
        assert row is not None
        return row[0]

    assert factor(session) == "totp"
    assert factor(other) is None


async def test_a_refresh_copies_the_recorded_factor_forward_unchanged(
    harness: RealM01Harness,
) -> None:
    await harness.member("ana@example.com", "A", "viewer")
    session = await harness.login("ana@example.com")
    enrollment = await harness.start_two_factor(session)
    await harness.confirm_two_factor(session, enrollment, harness.totp("ana@example.com"))
    before = harness.su.execute(
        "SELECT second_factor_at, second_factor_method FROM m01_identity.refresh_tokens "
        "WHERE hash = %s",
        (sha(session.refresh_token.get_secret_value()),),
    ).fetchone()
    rotated = await harness.refresh(session)
    assert rotated.rotated
    after = harness.su.execute(
        "SELECT second_factor_at, second_factor_method FROM m01_identity.refresh_tokens "
        "WHERE hash = %s",
        (sha(rotated.session.refresh_token.get_secret_value()),),
    ).fetchone()
    assert before is not None and before[0] is not None
    assert after == before


async def test_the_seed_is_stored_sealed_with_its_key_version(harness: RealM01Harness) -> None:
    await harness.member("ana@example.com", "A", "viewer")
    session = await harness.login("ana@example.com")
    await harness.start_two_factor(session)
    row = harness.su.execute(
        "SELECT sealed_seed, installation_key_version, enrolled_at FROM m01_identity.two_factor"
    ).fetchone()
    assert row is not None
    seed = await harness.totp_seed("ana@example.com")
    assert seed not in bytes(row[0])
    assert row[1] == 1 and row[2] is None  # pending until confirmed


async def test_step_up_needs_a_live_session(harness: RealM01Harness) -> None:
    await harness.user("ana@example.com", two_factor=True)
    await harness.member("ana@example.com", "A", "viewer")
    session = await harness.login("ana@example.com")
    await harness.logout(session)
    refused = harness.step_up(session, harness.totp("ana@example.com"))
    assert await code_of(refused) == "auth.unauthenticated"


async def test_the_routes_over_http(harness: RealM01Harness) -> None:
    await harness.member("ana@example.com", "A", "viewer")
    session = await harness.login("ana@example.com")
    bearer = {"Authorization": f"Bearer {session.access_token.get_secret_value()}"}
    async with client(harness) as http:
        nobody = await http.post("/v1/me/two-factor")
        assert (nobody.status_code, nobody.json()["error"]["code"]) == (
            401,
            "auth.unauthenticated",
        )
        for method, path in (
            ("GET", "/v1/me/two-factor"),
            ("DELETE", "/v1/me/two-factor/enrollment"),
        ):
            anonymous = await http.request(method, path)
            assert (anonymous.status_code, anonymous.json()["error"]["code"]) == (
                401,
                "auth.unauthenticated",
            ), path
        before = await http.get("/v1/me/two-factor", headers=bearer)
        assert (before.status_code, before.json()) == (200, {"enrolled": False, "pending": False})
        dropped = await http.post("/v1/me/two-factor", headers=bearer)
        assert dropped.status_code == 200, dropped.text
        pending = await http.get("/v1/me/two-factor", headers=bearer)
        assert (pending.status_code, pending.json()) == (200, {"enrolled": False, "pending": True})
        secret_of_dropped = dropped.json()["otpauth_uri"].split("secret=")[1].split("&")[0]
        assert secret_of_dropped not in pending.text
        assert dropped.json()["enrollment_id"] not in pending.text
        cancelled = await http.delete("/v1/me/two-factor/enrollment", headers=bearer)
        assert (cancelled.status_code, cancelled.content) == (204, b"")
        after = await http.get("/v1/me/two-factor", headers=bearer)
        assert after.json() == {"enrolled": False, "pending": False}
        started = await http.post("/v1/me/two-factor", headers=bearer)
        assert started.status_code == 200, started.text
        body = started.json()
        assert body["otpauth_uri"].startswith("otpauth://totp/")
        secret = body["otpauth_uri"].split("secret=")[1].split("&")[0]
        seed = base64.b32decode(secret + "=" * (-len(secret) % 8))
        harness.seeds["ana@example.com"] = seed
        confirmed = await http.post(
            "/v1/me/two-factor/confirmation",
            headers=bearer,
            json={"enrollment_id": body["enrollment_id"], "code": harness.totp("ana@example.com")},
        )
        assert confirmed.status_code == 204, confirmed.text
        on = await http.get("/v1/me/two-factor", headers=bearer)
        assert on.json() == {"enrolled": True, "pending": False}
        kept = await http.delete("/v1/me/two-factor/enrollment", headers=bearer)
        assert (kept.status_code, kept.json()["error"]["code"]) == (
            409,
            "auth.two_factor_already_enrolled",
        )
        await harness.advance(timedelta(seconds=30))
        stepped = await http.post(
            "/v1/auth/step-up",
            headers={**GUARD, **bearer, "Cookie": cookie_header(session.refresh_token)},
            json={"code": harness.totp("ana@example.com")},
        )
        assert stepped.status_code == 204, stepped.text
        await harness.advance(timedelta(seconds=30))
        removed = await http.request(
            "DELETE",
            "/v1/me/two-factor",
            headers=bearer,
            json={"code": harness.totp("ana@example.com")},
        )
        assert removed.status_code == 204, removed.text
    assert not (await harness.current_user(session))["two_factor_enrolled"]


async def test_a_challenge_is_not_a_session(harness: RealM01Harness) -> None:
    """The challenge type carries an attempt id and nothing a route could mint a cookie from."""
    await harness.user("ana@example.com", two_factor=True)
    await harness.member("ana@example.com", "A", "viewer")
    result = await harness.accounts.login_with_password("ana@example.com", SecretStr(PASSWORD))
    assert isinstance(result, SecondFactorChallenge)
    assert not hasattr(result, "refresh_token")


# --- wrong codes are counted (security review round 1 on oaf-api#265) ---------------------------

INVALID = "auth.second_factor_invalid"


def wrong_code(harness: RealM01Harness, email: str) -> str:
    """A six-digit code no step near now admits for ``email``'s seed."""
    seed = SecretBytes(harness.seeds[email])
    now = db_step(harness)
    near = {totp.code_for_step(seed, now + d) for d in range(-3, 4)}
    return next(c for c in (f"{n:06d}" for n in range(100000, 100100)) if c not in near)


async def refusal(step: Any) -> tuple[str, int] | None:
    try:
        await step
    except ApiError as exc:
        return exc.code, exc.status
    return None


async def attempt_for(harness: RealM01Harness, email: str) -> str:
    first = await harness.login_with_password(email, PASSWORD)
    assert first.attempt_id is not None
    return first.attempt_id


def factor_row(harness: RealM01Harness, email: str) -> Any:
    return harness.su.execute(
        "SELECT f.failed_codes, f.codes_refused_until > now(), "
        "f.codes_refused_until - now(), f.enrolled_at IS NOT NULL "
        "FROM m01_identity.two_factor f JOIN m01_identity.users u ON u.id = f.user_id "
        "WHERE lower(u.email) = lower(%s)",
        (email,),
    ).fetchone()


async def test_five_wrong_codes_refuse_a_correct_one_and_the_window_expiring_readmits(
    harness: RealM01Harness,
) -> None:
    """Each wrong code on its own fresh attempt, so the per-attempt burn plays no part: what
    refuses the sixth, correct, code is the per-user count alone."""
    await harness.user("ana@example.com", two_factor=True)
    await harness.member("ana@example.com", "A", "viewer")
    away_from_a_step_boundary()
    wrong = wrong_code(harness, "ana@example.com")
    answers = []
    for _ in range(5):
        attempt = await attempt_for(harness, "ana@example.com")
        answers.append(await refusal(harness.complete_second_factor(attempt, wrong)))
    assert answers == [(INVALID, 401)] * 5
    row = factor_row(harness, "ana@example.com")
    assert row is not None and row[0] == 5 and row[1] is True
    # Fifteen minutes from the fifth failure, on the database clock.
    assert timedelta(minutes=14) < row[2] <= timedelta(minutes=15)
    # A correct code is now refused, with exactly the answer a wrong code gets: no lockout oracle.
    attempt = await attempt_for(harness, "ana@example.com")
    locked = await refusal(harness.complete_second_factor(attempt, harness.totp("ana@example.com")))
    wrong_now = await refusal(harness.complete_second_factor(attempt, wrong))
    assert locked == wrong_now == (INVALID, 401)
    # The refused correct code was not spent and the window was not extended by the refusals.
    row = factor_row(harness, "ana@example.com")
    assert row is not None and row[0] == 5 and row[2] <= timedelta(minutes=15)
    # Once the window has passed, the same user is admitted again.
    await harness.advance(timedelta(minutes=15, seconds=1))
    attempt = await attempt_for(harness, "ana@example.com")
    session = await harness.complete_second_factor(attempt, harness.totp("ana@example.com"))
    assert session.access_token.get_secret_value()
    row = factor_row(harness, "ana@example.com")
    assert row is not None and row[0] == 0  # a good code clears the count


async def test_four_wrong_codes_are_not_yet_a_refusal(harness: RealM01Harness) -> None:
    """The limit is five, not four: and a good code clears a partial count."""
    await harness.user("ana@example.com", two_factor=True)
    await harness.member("ana@example.com", "A", "viewer")
    away_from_a_step_boundary()
    for _ in range(2):
        wrong = wrong_code(harness, "ana@example.com")
        for _ in range(4):
            attempt = await attempt_for(harness, "ana@example.com")
            assert await refusal(harness.complete_second_factor(attempt, wrong)) == (INVALID, 401)
        attempt = await attempt_for(harness, "ana@example.com")
        session = await harness.complete_second_factor(attempt, harness.totp("ana@example.com"))
        assert session.access_token.get_secret_value()
        await harness.advance(timedelta(seconds=30))


async def test_the_fifth_wrong_code_on_one_attempt_burns_it(harness: RealM01Harness) -> None:
    await harness.user("ana@example.com", two_factor=True)
    await harness.member("ana@example.com", "A", "viewer")
    away_from_a_step_boundary()
    wrong = wrong_code(harness, "ana@example.com")
    burning = await attempt_for(harness, "ana@example.com")
    for _ in range(4):
        assert await refusal(harness.complete_second_factor(burning, wrong)) == (INVALID, 401)
    # A good code on another attempt clears the user's count, so the user is far from refused and
    # what happens next to ``burning`` is the attempt's own count.
    other = await attempt_for(harness, "ana@example.com")
    await harness.complete_second_factor(other, harness.totp("ana@example.com"))
    await harness.advance(timedelta(seconds=30))
    assert await refusal(harness.complete_second_factor(burning, wrong)) == (INVALID, 401)
    row = harness.su.execute(
        "SELECT failed_codes, consumed_at IS NOT NULL FROM m01_identity.second_factor_attempts "
        "WHERE attempt_hash = %s",
        (sha(burning),),
    ).fetchone()
    assert row == (5, True)
    burned = harness.complete_second_factor(burning, harness.totp("ana@example.com"))
    assert await code_of(burned) == "auth.token_expired"
    # The user is not refused: a new attempt with a good code is admitted.
    fresh = await attempt_for(harness, "ana@example.com")
    session = await harness.complete_second_factor(fresh, harness.totp("ana@example.com"))
    assert session.access_token.get_secret_value()


async def test_each_refused_code_is_audited_and_counted_without_the_code(
    harness: RealM01Harness,
) -> None:
    ana = await harness.user("ana@example.com", two_factor=True)
    await harness.member("ana@example.com", "A", "viewer")
    away_from_a_step_boundary()
    wrong = wrong_code(harness, "ana@example.com")
    before = len(await harness.audit())
    for _ in range(6):  # five wrong, then one inside the refusal window
        attempt = await attempt_for(harness, "ana@example.com")
        await code_of(harness.complete_second_factor(attempt, wrong))
    failed = [i for i in (await harness.audit())[before:] if i.action == "login_failed"]
    assert len(failed) == 6
    for item in failed:
        assert item.scope == "installation" and item.source == "system"
        assert ana in item.text and "completeSecondFactor" in item.text
        assert "oaf-auth" in item.text
        assert wrong not in item.text
    assert "'refused': False" in failed[4].text and "'refused': True" in failed[5].text
    counted = harness.su.execute(
        "SELECT COALESCE(sum(value), 0) FROM m01_identity.auth_counters "
        "WHERE name = 'failed_second_factors'"
    ).fetchone()
    assert counted == (6,)


def recorded_factor(harness: RealM01Harness, session: Any) -> Any:
    """The family's recorded second-factor time. An enrolled user's harness login already records
    one, so a test reads whether it moved, not whether it is there."""
    row = harness.su.execute(
        "SELECT second_factor_at FROM m01_identity.refresh_tokens WHERE hash = %s",
        (sha(session.refresh_token.get_secret_value()),),
    ).fetchone()
    assert row is not None
    return row[0]


@pytest.mark.parametrize("operation", ["stepUp", "removeTwoFactor", "confirmTwoFactorEnrollment"])
async def test_every_code_check_counts_toward_the_refusal(
    harness: RealM01Harness, operation: str
) -> None:
    """Five wrong codes through the operation refuse a correct one through it, the refusal leaves
    nothing changed, and once the window is over the same correct code does what it should."""
    enrolled = operation != "confirmTwoFactorEnrollment"
    await harness.user("ana@example.com", two_factor=enrolled)
    await harness.member("ana@example.com", "A", "viewer")
    session = await harness.login("ana@example.com")
    away_from_a_step_boundary()
    enrollment = "" if enrolled else await harness.start_two_factor(session)

    def check(code: str) -> Any:
        if operation == "stepUp":
            return harness.step_up(session, code)
        if operation == "removeTwoFactor":
            return harness.remove_two_factor(session, code)
        return harness.confirm_two_factor(session, enrollment, code)

    before = len(await harness.audit())
    factor_before = recorded_factor(harness, session)
    wrong = wrong_code(harness, "ana@example.com")
    for _ in range(5):
        assert await refusal(check(wrong)) == (INVALID, 401)
    good = harness.totp("ana@example.com")
    assert await refusal(check(good)) == (INVALID, 401)
    row = factor_row(harness, "ana@example.com")
    assert row is not None and row[1] is True and row[3] is enrolled  # nothing changed
    assert recorded_factor(harness, session) == factor_before
    failed = [i for i in (await harness.audit())[before:] if i.action == "login_failed"]
    assert len(failed) == 6 and all(operation in i.text for i in failed)
    # The window, closed by hand: the session would not outlive advancing fifteen minutes.
    harness.su.execute(
        "UPDATE m01_identity.two_factor SET codes_refused_until = now() - interval '1 second', "
        "failures_since = now() - interval '16 minutes'"
    )
    assert await refusal(check(good)) is None
    if operation == "removeTwoFactor":
        assert factor_row(harness, "ana@example.com") is None
    else:
        after = recorded_factor(harness, session)
        assert after is not None and (factor_before is None or after > factor_before)


async def test_a_password_reset_closes_the_users_pending_attempts(harness: RealM01Harness) -> None:
    await harness.set_email_configured(True)
    await harness.user("ana@example.com", two_factor=True)
    await harness.member("ana@example.com", "A", "viewer")
    await harness.user("bo@example.com", two_factor=True)
    await harness.member("bo@example.com", "A", "viewer")
    pending = await attempt_for(harness, "ana@example.com")
    others = await attempt_for(harness, "bo@example.com")
    await harness.request_password_reset("ana@example.com")
    token = harness.emailed_token("ana@example.com", "reset_password")
    assert token is not None
    await harness.confirm_password_reset(token, "a whole new password 1")
    closed = harness.complete_second_factor(pending, harness.totp("ana@example.com"))
    assert await code_of(closed) == "auth.token_expired"
    # Another user's attempt is not the reset's to close.
    session = await harness.complete_second_factor(others, harness.totp("bo@example.com"))
    assert session.access_token.get_secret_value()


async def test_remove_is_refused_for_an_owner_of_a_suspended_publisher(
    harness: RealM01Harness,
) -> None:
    await harness.user("ana@example.com", two_factor=True)
    await harness.member("ana@example.com", "A", "viewer")
    await harness.member("ana@example.com", "P", "owner")
    await harness.set_tenant("P", is_publisher=True, state="suspended")
    session = await harness.login("ana@example.com", tenant="A")
    away_from_a_step_boundary()
    refused = harness.remove_two_factor(session, harness.totp("ana@example.com"))
    assert await code_of(refused) == "auth.two_factor_required_for_role"
    assert factor_row(harness, "ana@example.com") is not None
    # The same owner of the same tenant, no longer a publisher, may remove it: the refusal was the
    # publisher, not the suspension or the ownership.
    await harness.set_tenant("P", is_publisher=False)
    await harness.remove_two_factor(session, harness.totp("ana@example.com"))
    assert factor_row(harness, "ana@example.com") is None


async def test_enrolling_ends_the_other_sign_ins_the_gate_was_holding(
    harness: RealM01Harness,
) -> None:
    """oaf-api#91. A sign-in made with a stolen password is held at the enrolment gate of a
    workspace that requires two-factor. The gate asks whether the **user** is enrolled, so without
    this the owner of the account enrolling on their own device would let the other one through
    with no code ever presented. The other sign-in ends, both halves of it; the one that enrolled
    carries on, and so do another user's and Ana's own in a workspace that does not require a
    factor, which is asked for a code when it tries to enter the one that does."""
    await harness.member("ana@example.com", "A", "viewer")
    await harness.member("bo@example.com", "B", "viewer")
    await harness.set_tenant("A", require_two_factor=True)
    other = await harness.login("ana@example.com", tenant="A")
    mine = await harness.login("ana@example.com", tenant="A")
    bo = await harness.login("bo@example.com", tenant="B")
    await harness.member("ana@example.com", "B", "viewer")
    elsewhere = await harness.login("ana@example.com", tenant="B")
    assert (await harness.http("listMembers", session=other)).status == 403
    away_from_a_step_boundary()
    enrollment = await harness.start_two_factor(mine)

    # A wrong code enrols nothing and ends nothing.
    wrong = wrong_code(harness, "ana@example.com")
    assert await code_of(harness.confirm_two_factor(mine, enrollment, wrong)) == INVALID
    assert (await harness.http("listMembers", session=other)).status == 403

    await harness.confirm_two_factor(mine, enrollment, harness.totp("ana@example.com"))

    assert (await harness.http("listMembers", session=other)).status == 401
    assert await code_of(harness.refresh(other)) in ("auth.refresh_invalid", "auth.refresh_reused")
    assert (await harness.http("listMembers", session=mine)).status == 200
    assert (await harness.refresh(mine)).session.access_token.get_secret_value()
    assert (await harness.http("listMembers", session=bo)).status == 200
    assert (await harness.http("listMembers", session=elsewhere)).status == 200
    assert await code_of(harness.switch(elsewhere, "A")) == "auth.step_up_required"


async def test_enrolling_the_operator_ends_their_other_sign_ins_in_any_workspace(
    harness: RealM01Harness,
) -> None:
    """The first-admin gate holds an unenrolled operator whatever the workspace's policy says, so
    the operator's other sign-in ends even in a workspace that requires no two-factor."""
    await harness.user("root@example.com", operator=True)
    await harness.member("root@example.com", "A", "owner")
    other = await harness.login("root@example.com", tenant="A")
    mine = await harness.login("root@example.com", tenant="A")
    held = await harness.http("listMembers", session=other)
    assert held.error_code == "auth.two_factor_enrolment_required"
    away_from_a_step_boundary()
    enrollment = await harness.start_two_factor(mine)

    await harness.confirm_two_factor(mine, enrollment, harness.totp("root@example.com"))

    assert (await harness.http("listMembers", session=other)).status == 401
    assert (await harness.http("listMembers", session=mine)).status == 200


async def test_a_sign_in_made_while_the_enrolment_is_being_confirmed_is_not_spared(
    harness: RealM01Harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The policy is read before the enrolling transaction. Turned on, and signed in under, in
    between: that sign-in is held by the gate, and the earlier "not required" must not spare it."""
    await harness.member("ana@example.com", "A", "viewer")
    mine = await harness.login("ana@example.com", tenant="A")
    away_from_a_step_boundary()
    enrollment = await harness.start_two_factor(mine)
    read = harness.two_factor._not_held
    since: list[Any] = []

    async def read_then_turn_on(caller: Any) -> Any:
        answer = await read(caller)
        await harness.set_tenant("A", require_two_factor=True)
        since.append(await harness.login("ana@example.com", tenant="A"))
        return answer

    monkeypatch.setattr(harness.two_factor, "_not_held", read_then_turn_on)

    await harness.confirm_two_factor(mine, enrollment, harness.totp("ana@example.com"))

    assert (await harness.http("listMembers", session=since[0])).status == 401
    assert (await harness.http("listMembers", session=mine)).status == 200


async def test_a_login_that_checked_before_the_enrolment_still_gets_the_second_step(
    harness: RealM01Harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """oaf-api#91. The login reads "not enrolled", then the owner enrols and the sign-ins
    being held are ended, then the login goes to mint: it must not leave a sign-in that never
    presented a code. Driven in that order by enrolling at the login's own step in between."""
    ana = await harness.user("ana@example.com")
    await harness.member("ana@example.com", "A", "viewer")
    mine = await harness.login("ana@example.com", tenant="A")
    away_from_a_step_boundary()
    enrollment = await harness.start_two_factor(mine)
    code = harness.totp("ana@example.com")
    between = harness.accounts._tenant_for

    async def enrol_then_choose(conn: Any, user: uuid.UUID) -> uuid.UUID:
        await harness.confirm_two_factor(mine, enrollment, code)
        return await between(conn, user)

    monkeypatch.setattr(harness.accounts, "_tenant_for", enrol_then_choose)

    outcome = await harness.login_with_password("ana@example.com", PASSWORD)

    assert outcome.session is None and outcome.attempt_id is not None
    live = harness.su.execute(
        "SELECT DISTINCT second_factor_method FROM m01_identity.refresh_tokens "
        "WHERE user_id = %s AND NOT revoked",
        (to_uuid(ana, "usr"),),
    ).fetchall()
    assert live == [("totp",)]


async def test_remove_is_refused_while_the_callers_workspace_requires_two_factor(
    harness: RealM01Harness,
) -> None:
    """oaf-api#91: "anyone may set up or remove their own two-factor" holds **where the workspace
    does not require it**. Where it does, removal is refused whatever the code -- otherwise a
    member held to enrolment by the setting could enrol, remove the factor and be held again at
    the next login, and the requirement would be satisfied by nobody."""
    await harness.user("ana@example.com", two_factor=True)
    await harness.member("ana@example.com", "A", "viewer")
    await harness.set_tenant("A", require_two_factor=True)
    session = await harness.login("ana@example.com", tenant="A")
    away_from_a_step_boundary()

    refused = harness.remove_two_factor(session, harness.totp("ana@example.com"))

    assert await code_of(refused) == "auth.two_factor_required_for_role"
    assert factor_row(harness, "ana@example.com") is not None
    # The same member of the same workspace, once the setting is off again: the refusal was the
    # policy and nothing else.
    await harness.set_tenant("A", require_two_factor=False)
    await harness.remove_two_factor(session, harness.totp("ana@example.com"))
    assert factor_row(harness, "ana@example.com") is None


def attempts(harness: RealM01Harness) -> set[tuple[str, str]]:
    rows = harness.su.execute(
        "SELECT u.email, a.attempt_hash FROM m01_identity.second_factor_attempts a "
        "JOIN m01_identity.users u ON u.id = a.user_id"
    ).fetchall()
    return {(str(r[0]), str(r[1])) for r in rows}


async def test_a_new_attempt_sweeps_the_users_dead_ones_and_nothing_else(
    harness: RealM01Harness,
) -> None:
    await harness.user("ana@example.com", two_factor=True)
    await harness.member("ana@example.com", "A", "viewer")
    await harness.user("bo@example.com", two_factor=True)
    await harness.member("bo@example.com", "A", "viewer")
    away_from_a_step_boundary()
    consumed = await attempt_for(harness, "ana@example.com")
    await harness.complete_second_factor(consumed, harness.totp("ana@example.com"))
    expired = await attempt_for(harness, "ana@example.com")
    harness.su.execute(
        "UPDATE m01_identity.second_factor_attempts SET expires_at = now() - interval '1 second' "
        "WHERE attempt_hash = %s",
        (sha(expired),),
    )
    live = await attempt_for(harness, "ana@example.com")
    bo_dead = await attempt_for(harness, "bo@example.com")
    harness.su.execute(
        "UPDATE m01_identity.second_factor_attempts SET consumed_at = now() "
        "WHERE attempt_hash = %s",
        (sha(bo_dead),),
    )
    newest = await attempt_for(harness, "ana@example.com")
    assert attempts(harness) == {
        ("ana@example.com", sha(live)),
        ("ana@example.com", sha(newest)),
        ("bo@example.com", sha(bo_dead)),
    }


async def test_oaf_auth_holds_exactly_these_grants_on_the_attempts(
    harness: RealM01Harness,
) -> None:
    """The sweep's DELETE is table-wide, because a DELETE grant has no column form; everything else
    is pinned exactly, so a later grant widening the table fails here."""
    tables = harness.su.execute(
        "SELECT privilege_type FROM information_schema.role_table_grants "
        "WHERE grantee = 'oaf_auth' AND table_schema = 'm01_identity' "
        "AND table_name = 'second_factor_attempts' ORDER BY 1"
    ).fetchall()
    assert [r[0] for r in tables] == ["DELETE", "INSERT", "SELECT"]
    updates = harness.su.execute(
        "SELECT column_name FROM information_schema.column_privileges "
        "WHERE grantee = 'oaf_auth' AND table_schema = 'm01_identity' "
        "AND table_name = 'second_factor_attempts' AND privilege_type = 'UPDATE' ORDER BY 1"
    ).fetchall()
    assert [r[0] for r in updates] == ["consumed_at", "failed_codes"]
    others = harness.su.execute(
        "SELECT grantee, privilege_type FROM information_schema.role_table_grants "
        "WHERE table_schema = 'm01_identity' AND table_name = 'second_factor_attempts' "
        "AND grantee NOT IN ('oaf_auth', current_user) "
        "AND grantee <> (SELECT tableowner FROM pg_tables WHERE schemaname = 'm01_identity' "
        "AND tablename = 'second_factor_attempts')"
    ).fetchall()
    assert others == []
