# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``changePassword`` (M01 section 3, *The signed-in user*): the signed-in user sets a new password
with the current one, and a code when two-factor is enrolled. Every other sign-in of the user is
signed out; the one that made the change stays."""

from datetime import timedelta
from typing import Any

import httpx2 as httpx
from oaf_kernel.errors import ApiError
from oaf_kernel.testing.m01_identity import Session
from pydantic import SecretStr

from oaf_api.auth_app import create_auth_app
from oaf_api.settings import Settings
from tests.m01.harness import PASSWORD, UI_ORIGIN, RealM01Harness

NEW_PASSWORD = "planted-new-password-3"


async def code(step: Any) -> str | None:
    try:
        await step
    except ApiError as exc:
        return exc.code
    return None


def change(
    harness: RealM01Harness,
    session: Session,
    current: str,
    new: str,
    factor: str | None = None,
) -> Any:
    return harness.accounts.change_password(
        session.access_token, SecretStr(current), SecretStr(new), factor
    )


def stored_hash(harness: RealM01Harness, email: str) -> str:
    row = harness.su.execute(
        "SELECT password_hash FROM m01_identity.users WHERE lower(email) = lower(%s)", (email,)
    ).fetchone()
    assert row is not None
    return str(row[0])


async def live(harness: RealM01Harness, session: Session) -> bool:
    try:
        await harness.resolve(session)
    except ApiError:
        return False
    return True


async def test_the_new_password_signs_in_and_the_old_one_does_not(
    harness: RealM01Harness,
) -> None:
    await harness.member("ana@example.com", "A", "viewer")
    session = await harness.login("ana@example.com")
    await change(harness, session, PASSWORD, NEW_PASSWORD)
    assert (await harness.login_with_password("ana@example.com", NEW_PASSWORD)).session
    old = harness.login_with_password("ana@example.com", PASSWORD)
    assert await code(old) == "auth.invalid_credentials"


async def test_other_sign_ins_are_signed_out_and_this_one_stays(harness: RealM01Harness) -> None:
    await harness.member("ana@example.com", "A", "viewer")
    await harness.member("bo@example.com", "A", "viewer")
    mine = await harness.login("ana@example.com")
    elsewhere = await harness.login("ana@example.com")
    somebody_else = await harness.login("bo@example.com")
    await change(harness, mine, PASSWORD, NEW_PASSWORD)
    assert await live(harness, mine)
    assert not await live(harness, elsewhere)
    assert await code(harness.refresh(elsewhere)) is not None
    assert await live(harness, somebody_else)
    # The kept sign-in still refreshes.
    await harness.advance(timedelta(seconds=11))
    refreshed = await harness.refresh(mine)
    assert await live(harness, refreshed.session)


async def test_a_wrong_current_password_changes_nothing_and_is_audited(
    harness: RealM01Harness,
) -> None:
    await harness.member("ana@example.com", "A", "viewer")
    session = await harness.login("ana@example.com")
    elsewhere = await harness.login("ana@example.com")
    before = stored_hash(harness, "ana@example.com")
    refused = change(harness, session, "planted-wrong-pass", NEW_PASSWORD)
    assert await code(refused) == "auth.current_password_invalid"
    assert stored_hash(harness, "ana@example.com") == before
    assert await live(harness, elsewhere)
    [entry] = harness.observability.entries(None)
    assert entry.action == "login_failed"
    assert entry.after == {"method": "password", "reason": "auth.current_password_invalid"}
    assert "planted-wrong-pass" not in repr(entry) and NEW_PASSWORD not in repr(entry)


async def test_the_new_password_follows_the_strength_rules(harness: RealM01Harness) -> None:
    await harness.member("ana@example.com", "A", "viewer")
    session = await harness.login("ana@example.com")
    assert await code(change(harness, session, PASSWORD, "short")) == "auth.weak_password"
    assert await code(change(harness, session, PASSWORD, "p" * 257)) == "request.validation"
    assert await code(change(harness, session, "p" * 257, NEW_PASSWORD)) == "request.validation"
    await change(harness, session, PASSWORD, NEW_PASSWORD)


async def test_a_signed_out_session_cannot_change_the_password(harness: RealM01Harness) -> None:
    await harness.member("ana@example.com", "A", "viewer")
    session = await harness.login("ana@example.com")
    await harness.logout(session)
    refused = change(harness, session, PASSWORD, NEW_PASSWORD)
    assert await code(refused) == "auth.unauthenticated"


async def test_two_factor_users_need_a_current_code(harness: RealM01Harness) -> None:
    await harness.user("ana@example.com", two_factor=True)
    await harness.member("ana@example.com", "A", "viewer")
    session = await harness.login("ana@example.com")
    before = stored_hash(harness, "ana@example.com")
    assert await code(change(harness, session, PASSWORD, NEW_PASSWORD)) == (
        "auth.second_factor_invalid"
    )
    assert await code(change(harness, session, PASSWORD, NEW_PASSWORD, "000000")) == (
        "auth.second_factor_invalid"
    )
    assert stored_hash(harness, "ana@example.com") == before
    await change(harness, session, PASSWORD, NEW_PASSWORD, harness.totp("ana@example.com"))
    assert stored_hash(harness, "ana@example.com") != before
    # The factor is kept: the next password sign-in still asks for a code.
    outcome = await harness.login_with_password("ana@example.com", NEW_PASSWORD)
    assert outcome.attempt_id is not None and outcome.session is None


async def test_pending_reset_links_stop_working(harness: RealM01Harness) -> None:
    await harness.set_email_configured(True)
    await harness.member("ana@example.com", "A", "viewer")
    await harness.request_password_reset("ana@example.com")
    token = harness.emailed_token("ana@example.com", "reset_password")
    assert token is not None
    session = await harness.login("ana@example.com")
    await change(harness, session, PASSWORD, NEW_PASSWORD)
    stale = harness.accounts.confirm_password_reset(token, SecretStr("another long password"))
    assert await code(stale) == "auth.token_invalid"


async def test_the_change_is_audited_without_the_password(harness: RealM01Harness) -> None:
    await harness.member("ana@example.com", "A", "viewer")
    session = await harness.login("ana@example.com")
    await change(harness, session, PASSWORD, NEW_PASSWORD)
    [item] = [i for i in await harness.audit() if i.action == "identity.user.password_changed"]
    assert item.tenant_id == harness.tenant("A")
    assert PASSWORD not in item.text and NEW_PASSWORD not in item.text


async def test_the_route_over_http(harness: RealM01Harness) -> None:
    await harness.member("ana@example.com", "A", "viewer")
    session = await harness.login("ana@example.com")
    bearer = {"Authorization": f"Bearer {session.access_token.get_secret_value()}"}
    app = create_auth_app(
        Settings(allowed_origins=[UI_ORIGIN]),
        sessions=harness.sessions,
        accounts=harness.accounts,
        two_factor=harness.two_factor,
    )
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="https://api.example.com") as http:
        nobody = await http.post(
            "/v1/me/password", json={"current_password": PASSWORD, "new_password": NEW_PASSWORD}
        )
        assert nobody.status_code == 401
        wrong = await http.post(
            "/v1/me/password",
            headers=bearer,
            json={"current_password": "planted-wrong-pass", "new_password": NEW_PASSWORD},
        )
        assert (wrong.status_code, wrong.json()["error"]["code"]) == (
            400,
            "auth.current_password_invalid",
        )
        malformed = await http.post("/v1/me/password", headers=bearer, json={"current": 1})
        assert malformed.status_code == 400
        assert PASSWORD not in malformed.text
        done = await http.post(
            "/v1/me/password",
            headers=bearer,
            json={"current_password": PASSWORD, "new_password": NEW_PASSWORD},
        )
        assert done.status_code == 204, done.text
