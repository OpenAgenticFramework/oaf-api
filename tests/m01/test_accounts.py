# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Sign-up, verification, password login, the handoff and reset, against the real ``AccountService``
on a real database (oaf-api#128; M01 section 3 and section 7 *Accounts and sign-up*).

Every refusal path the ticket's rulings name has a test here or in the contract suite
(``tests/contract/test_m01_real.py``); the definers' own guarantees are in
``tests/db/test_m01_signup_definers.py``. The literals the contract fixes (12 and 256 code points,
24 hours, 60 seconds, the link paths) are written out rather than imported from the module.
"""

import asyncio
import hashlib
import uuid
from datetime import datetime, timedelta, tzinfo
from typing import Any, Literal

import httpx2 as httpx
import pytest
from argon2 import PasswordHasher
from oaf_kernel.contracts.m13_observability import SendResult
from oaf_kernel.errors import ApiError
from oaf_kernel.internal.idempotency import bound_idempotency_key
from oaf_kernel.pagination import PageParams
from oaf_kernel.testing.m01_identity import PASSWORD as SUITE_PASSWORD
from pydantic import SecretStr

from oaf_api.auth_app import create_auth_app
from oaf_api.m01_identity import accounts as accounts_module
from oaf_api.m01_identity.accounts import AccountService
from oaf_api.m02_tenancy.service import PostgresTenancy
from oaf_api.settings import Settings
from tests.m01.harness import PASSWORD, UI_ORIGIN, RealM01Harness

LONG_ENOUGH = "x" * 12
NEW_PASSWORD = "planted-new-password-3"


def sha(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


async def code(step: Any) -> str | None:
    try:
        await step
    except ApiError as exc:
        return exc.code
    return None


async def open_signup(harness: RealM01Harness, *domains: str) -> None:
    await harness.set_sign_up_policy("open", domains)
    await harness.set_email_configured(True)


def users(harness: RealM01Harness, email: str) -> list[tuple[Any, ...]]:
    return harness.su.execute(
        "SELECT id, email, name, language, password_hash, email_verified_at "
        "FROM m01_identity.users WHERE lower(email) = lower(%s)",
        (email,),
    ).fetchall()


def tokens(harness: RealM01Harness, email: str, purpose: str) -> list[tuple[Any, ...]]:
    return harness.su.execute(
        "SELECT t.id, t.hash, t.used_at, t.pending_password_hash, t.pending_name, "
        "t.pending_language, t.invitation_token_hash FROM m01_identity.email_tokens t "
        "JOIN m01_identity.users u ON u.id = t.user_id "
        "WHERE lower(u.email) = lower(%s) AND t.purpose = %s ORDER BY t.expires_at, t.id",
        (email, purpose),
    ).fetchall()


def live_sessions(harness: RealM01Harness, email: str) -> int:
    row = harness.su.execute(
        "SELECT count(*) FROM oaf.credentials c JOIN m01_identity.users u ON u.id = c.subject_id "
        "WHERE lower(u.email) = lower(%s) AND c.kind = 'session' AND NOT c.revoked",
        (email,),
    ).fetchone()
    assert row is not None
    return int(row[0])


def families(harness: RealM01Harness, email: str) -> int:
    row = harness.su.execute(
        "SELECT count(*) FROM m01_identity.refresh_tokens r JOIN m01_identity.users u "
        "ON u.id = r.user_id WHERE lower(u.email) = lower(%s) AND NOT r.revoked",
        (email,),
    ).fetchone()
    assert row is not None
    return int(row[0])


def families_of(harness: RealM01Harness, email: str) -> set[uuid.UUID]:
    """The user's unrevoked refresh families."""
    rows = harness.su.execute(
        "SELECT DISTINCT r.family_id FROM m01_identity.refresh_tokens r "
        "JOIN m01_identity.users u ON u.id = r.user_id "
        "WHERE lower(u.email) = lower(%s) AND NOT r.revoked",
        (email,),
    ).fetchall()
    return {row[0] for row in rows}


class CountingHasher(PasswordHasher):
    """The real hasher, counting what it is asked to do."""

    def __init__(self) -> None:
        super().__init__()
        self.hashed = 0
        self.verified: list[str] = []

    def hash(self, password: str | bytes, *, salt: bytes | None = None) -> str:
        self.hashed += 1
        return super().hash(password, salt=salt)

    def verify(self, hash: str | bytes, password: str | bytes) -> Literal[True]:
        self.verified.append(hash if isinstance(hash, str) else hash.decode())
        return super().verify(hash, password)


def counted(harness: RealM01Harness) -> tuple[AccountService, CountingHasher]:
    hasher = CountingHasher()
    service = AccountService(
        harness.auth_engine,
        harness.sessions,
        PostgresTenancy(harness.auth_engine),
        None,
        harness.ordered_audit,
        harness.email,
        harness.origins,
        hasher=hasher,
    )
    hasher.hashed = 0  # the dummy hash made at start-up is not one of the paths counted
    return service, hasher


# --- sign-up ----------------------------------------------------------------------------------


async def test_signup_never_overwrites_an_existing_account_and_answers_202_always(
    harness: RealM01Harness,
) -> None:
    await open_signup(harness)
    accounts, hasher = counted(harness)
    assert await accounts.sign_up("ana@example.com", SecretStr("first-password-1"), "Ana", "en")
    [(user_id, _, name, language, password_hash, verified)] = users(harness, "ana@example.com")
    assert (name, language, password_hash, verified) == ("Ana", "en", None, None)
    first = tokens(harness, "ana@example.com", "verify_email")
    assert len(first) == 1

    # A second sign-up for the unverified address changes nothing about the user and deletes no
    # token: it adds one with its own pending values.
    status = await accounts.sign_up("ANA@example.com", SecretStr("second-password-2"), "Eve", "es")
    assert status == "sent"
    assert users(harness, "ana@example.com")[0][2:5] == ("Ana", "en", None)
    both = tokens(harness, "ana@example.com", "verify_email")
    assert len(both) == 2 and both[0] == first[0]
    assert (both[1][4], both[1][5]) == ("Eve", "es")
    ana_link = harness.emailed_token("ana@example.com", "verify_email")
    assert ana_link is not None  # the newest message: the second sign-up's

    # Clicking the second link applies the second token's values only and burns the first.
    await harness.confirm_email(ana_link)
    [(_, _, name, language, password_hash, verified)] = users(harness, "ana@example.com")
    assert (name, language) == ("Eve", "es") and verified is not None
    assert PasswordHasher().verify(password_hash, "second-password-2")
    assert all(t[2] is not None for t in tokens(harness, "ana@example.com", "verify_email"))

    # A verified address: 202, no row, no token, no mail -- and still one hash computed.
    sent = len(harness.observability.outbox)
    hasher.hashed = 0
    status = await accounts.sign_up("ana@example.com", SecretStr("third-password-3"), "Mal", "en")
    assert status == "sent" and hasher.hashed == 1
    assert len(users(harness, "ana@example.com")) == 1
    assert len(tokens(harness, "ana@example.com", "verify_email")) == 2
    assert len(harness.observability.outbox) == sent
    assert users(harness, "ana@example.com")[0][0] == user_id


async def test_signup_policy_and_domain_rule_case_insensitive_after_last_at(
    harness: RealM01Harness,
) -> None:
    assert await code(harness.sign_up("ana@example.com")) == "auth.signup_closed"
    await open_signup(harness, "example.com")
    assert await harness.sign_up("bo@EXAMPLE.com") == "sent"
    # The rule reads the part after the LAST "@": a local part that looks like the domain is not
    # the domain.
    refused = harness.sign_up('"x@example.com"@evil.example')
    assert await code(refused) == "auth.signup_domain_not_allowed"
    assert await code(harness.sign_up("cy@sub.example.com")) == "auth.signup_domain_not_allowed"


async def test_sign_in_options_methods_and_domain_rule_case_insensitive_after_last_at(
    harness: RealM01Harness,
) -> None:
    options = await harness.accounts.sign_in_options()
    assert (options.methods, options.sign_up) == (["password"], "invite_only")
    harness.su.execute(
        "UPDATE m01_identity.installation_auth_settings SET signup_mode = 'open', "
        'sign_in_providers = \'{"google": {"client_id": "c"}, "oidc": {"issuer": "i"}}\''
    )
    options = await harness.accounts.sign_in_options()
    assert (options.methods, options.sign_up) == (["password", "google", "oidc"], "open")


async def test_password_length_bounds_and_unknown_email_costs_one_hash(
    harness: RealM01Harness,
) -> None:
    await open_signup(harness)
    accounts, hasher = counted(harness)
    eleven, twelve = "a" * 11, "a" * 12
    assert await code(accounts.sign_up("a@example.com", SecretStr(eleven), "A", "en")) == (
        "auth.weak_password"
    )
    assert await code(accounts.sign_up("a@example.com", SecretStr("é" * 257), "A", "en")) == (
        "request.validation"
    )
    assert await accounts.sign_up("a@example.com", SecretStr(twelve), "A", "en") == "sent"
    assert await accounts.sign_up("b@example.com", SecretStr("é" * 256), "B", "en") == "sent"
    # Not trimmed: the padded password is a different password.
    padded = "  padded-password  "
    assert await accounts.sign_up("c@example.com", SecretStr(padded), "C", "en") == "sent"
    token = harness.emailed_token("c@example.com", "verify_email")
    assert token is not None
    await harness.confirm_email(token)
    assert await code(accounts.login_with_password("c@example.com", SecretStr(padded.strip()))) == (
        "auth.invalid_credentials"
    )
    assert (await accounts.login_with_password("c@example.com", SecretStr(padded))).access_token

    # Unknown email and a user with no password: one verification each, against the dummy hash.
    await harness.user("nopass@example.com")
    harness.su.execute(
        "UPDATE m01_identity.users SET password_hash = NULL WHERE email = 'nopass@example.com'"
    )
    for email in ("nobody@example.com", "nopass@example.com"):
        hasher.verified.clear()
        assert await code(accounts.login_with_password(email, SecretStr(PASSWORD))) == (
            "auth.invalid_credentials"
        )
        assert hasher.verified == [accounts._dummy], email
    assert accounts._dummy.startswith("$argon2id$")

    # The password before email_not_verified: a wrong password for an unverified sign-up is
    # invalid_credentials, the right one is email_not_verified.
    await accounts.sign_up("unv@example.com", SecretStr("unverified-pass-1"), "U", "en")
    assert await code(accounts.login_with_password("unv@example.com", SecretStr(PASSWORD))) == (
        "auth.invalid_credentials"
    )
    assert await code(
        accounts.login_with_password("unv@example.com", SecretStr("unverified-pass-1"))
    ) == ("auth.email_not_verified")

    # A disabled user's real hash is verified, once, and then refused.
    await harness.user("off@example.com")
    harness.su.execute(
        "UPDATE m01_identity.users SET disabled_at = now() WHERE email = 'off@example.com'"
    )
    hasher.verified.clear()
    assert await code(accounts.login_with_password("off@example.com", SecretStr(PASSWORD))) == (
        "auth.invalid_credentials"
    )
    assert len(hasher.verified) == 1 and hasher.verified[0] != accounts._dummy
    assert await code(accounts.login_with_password("x@example.com", SecretStr("p" * 257))) == (
        "request.validation"
    )


async def test_sign_up_without_email_delivery_returns_no_link_and_stays_unverified(
    harness: RealM01Harness,
) -> None:
    await harness.set_sign_up_policy("open")
    await harness.set_email_configured(False)
    assert await harness.sign_up("ana@example.com") == "not_configured"
    assert harness.observability.outbox == []
    assert users(harness, "ana@example.com")[0][5] is None
    assert await code(harness.login_with_password("ana@example.com", SUITE_PASSWORD)) == (
        "auth.email_not_verified"
    )


async def test_sign_up_personal_tenant_name_trimmed_cut_to_200_and_user_language(
    harness: RealM01Harness,
) -> None:
    await open_signup(harness)
    await harness.accounts.sign_up("ana@example.com", SecretStr(LONG_ENOUGH), "  Ana  ", "es")
    token = harness.emailed_token("ana@example.com", "verify_email")
    assert token is not None
    workspace = await harness.confirm_email(token)
    assert workspace is not None
    row = harness.su.execute(
        "SELECT t.name, t.default_language FROM m02_tenancy.tenants t "
        "JOIN oaf.memberships m ON m.tenant_id = t.id WHERE m.id = %s",
        (uuid.UUID(hex=workspace.membership_id.partition("_")[2]),),
    ).fetchone()
    assert row == ("Ana", "es")
    assert await code(harness.accounts.sign_up("b@example.com", SecretStr(LONG_ENOUGH), "", "en"))
    over = "n" * 201
    assert await code(harness.accounts.sign_up("b@example.com", SecretStr(LONG_ENOUGH), over, "en"))
    assert await code(harness.accounts.sign_up("b@example.com", SecretStr(LONG_ENOUGH), "B", "fr"))


class RecordingEmail:
    """The harness's email, keeping the idempotency key bound at each send."""

    def __init__(self, inner: Any) -> None:
        self.inner = inner
        self.keys: list[str | None] = []

    async def email_delivery_configured(self) -> bool:
        return bool(await self.inner.email_delivery_configured())

    async def send_email(self, *args: Any) -> SendResult:
        raise AssertionError("oaf-auth never sends tenanted mail")

    async def send_untenanted_email(self, *args: Any) -> SendResult:
        self.keys.append(bound_idempotency_key())
        result: SendResult = await self.inner.send_untenanted_email(*args)
        return result


class StubKeys:
    def __init__(self, outcome: str | None) -> None:
        self.outcome = outcome
        self.calls: list[tuple[str, str | None]] = []

    async def create_tenant_key_for_signup(self, lifecycle_id: str) -> str:
        self.calls.append((lifecycle_id, bound_idempotency_key()))
        if self.outcome is None:
            raise ApiError("platform.unavailable", status=503)
        return self.outcome


def _service(harness: RealM01Harness, *, keys: Any = None, email: Any = None) -> AccountService:
    return AccountService(
        harness.auth_engine,
        harness.sessions,
        PostgresTenancy(harness.auth_engine),
        keys,
        harness.ordered_audit,
        email if email is not None else harness.email,
        harness.origins,
    )


async def test_mail_idempotency_key_is_mail_email_token_id(harness: RealM01Harness) -> None:
    await open_signup(harness)
    email = RecordingEmail(harness.email)
    accounts = _service(harness, email=email)
    await accounts.sign_up("ana@example.com", SecretStr(LONG_ENOUGH), "Ana", "en")
    [verify] = tokens(harness, "ana@example.com", "verify_email")
    await accounts.request_password_reset("ana@example.com")
    [reset] = tokens(harness, "ana@example.com", "password_reset")
    assert email.keys == [f"mail:{verify[0]}", f"mail:{reset[0]}"]


@pytest.mark.parametrize(
    ("outcome", "state"),
    [("created", "active"), ("already_created", "active"), (None, "setting_up")],
)
async def test_sign_up_state_active_only_when_key_created_else_setting_up_200(
    harness: RealM01Harness, outcome: str | None, state: str
) -> None:
    await open_signup(harness)
    keys = StubKeys(outcome)
    accounts = _service(harness, keys=keys)
    await accounts.sign_up("ana@example.com", SecretStr(LONG_ENOUGH), "Ana", "en")
    token = harness.emailed_token("ana@example.com", "verify_email")
    assert token is not None
    verified = await accounts.confirm_email_verification(token)
    assert verified.workspace is not None and verified.workspace.state == state
    [(lifecycle, key)] = keys.calls
    assert key == f"signup-key:{lifecycle}"
    # The durable job was enqueued in the sign-up transaction whatever the fast path answered.
    jobs = harness.su.execute(
        "SELECT count(*) FROM oaf.jobs WHERE kind = 'create_tenant_key'"
    ).fetchone()
    assert jobs == (1,)


# --- tokens -----------------------------------------------------------------------------------


async def test_email_token_stored_as_sha256_and_never_the_value(harness: RealM01Harness) -> None:
    await open_signup(harness)
    await harness.sign_up("ana@example.com")
    token = harness.emailed_token("ana@example.com", "verify_email")
    assert token is not None
    value = token.get_secret_value()
    assert len(value) == 43  # token_urlsafe(32)
    [row] = tokens(harness, "ana@example.com", "verify_email")
    assert row[1] == sha(value)
    dump = repr(harness.su.execute("SELECT * FROM m01_identity.email_tokens").fetchall())
    assert value not in dump


async def test_email_token_links_use_first_recorded_ui_origin_and_fragment(
    harness: RealM01Harness,
) -> None:
    await open_signup(harness)
    await harness.sign_up("ana@example.com")
    await harness.request_password_reset("ana@example.com")
    links = [m.params["link"] for m in harness.observability.outbox]
    assert links[0].startswith(f"{UI_ORIGIN}/auth/verify-email#token=")
    assert links[1].startswith(f"{UI_ORIGIN}/auth/reset-password#token=")
    assert all("?" not in link for link in links)


async def test_emailed_invitation_link_is_under_the_ui_origin(harness: RealM01Harness) -> None:
    """The invitation mail carries a link a mail reader can open: the UI's origin, then the path.
    A bare ``/auth/invitation#token=`` arrived as text nobody could click."""
    await harness.set_email_configured(True)
    await harness.invite("ana@example.com", "builder")
    [sent] = [m for m in harness.observability.outbox if m.template == "invitation"]
    assert sent.params["link"].startswith(f"{UI_ORIGIN}/auth/invitation#token=")


async def test_an_invitation_whose_mail_was_given_up_on_says_so(harness: RealM01Harness) -> None:
    """The invitation stores the id M13 gave its mail, and ``listInvitations`` shows the reason
    once M13 gives up on that mail. The other invitation, whose mail is fine, shows nothing."""
    await harness.set_email_configured(True)
    await harness.invite("ana@example.com", "builder")
    await harness.invite("bea@example.com", "builder")
    mail = {m.to: m.id for m in harness.observability.outbox if m.template == "invitation"}
    stored = dict(
        harness.su.execute(
            "SELECT email, email_id FROM m01_identity.invitations WHERE email LIKE '%%@example.com'"
        ).fetchall()
    )
    assert {e: f"eml_{u.hex}" for e, u in stored.items()} == mail
    by = await harness.member_context("inviter-a@example.com", "A")

    async def listed() -> dict[str, str | None]:
        page = await harness.identity.list_invitations(by, PageParams())
        return {i.email: i.delivery_error for i in page.items}

    assert await listed() == {"ana@example.com": None, "bea@example.com": None}
    harness.observability.give_up_on(mail["ana@example.com"], "smtp_refused")
    assert await listed() == {"ana@example.com": "smtp_refused", "bea@example.com": None}
    # A revoked invitation is not pending, so its old mail is no longer the admin's problem.
    [ana] = [
        i
        for i in (await harness.identity.list_invitations(by, PageParams())).items
        if i.email == "ana@example.com"
    ]
    await harness.identity.revoke_invitation(by, ana.invitation_id)
    assert (await listed())["ana@example.com"] is None


async def test_copyable_invitation_link_is_under_the_ui_origin(harness: RealM01Harness) -> None:
    await harness.set_email_configured(False)
    invitation = await harness.invite("bea@example.com", "builder")
    assert invitation.link is not None
    assert invitation.link.startswith(f"{UI_ORIGIN}/auth/invitation#token=")


async def test_email_token_single_use_under_concurrent_confirmation(
    harness: RealM01Harness,
) -> None:
    await open_signup(harness)
    await harness.sign_up("ana@example.com")
    token = harness.emailed_token("ana@example.com", "verify_email")
    assert token is not None
    results = await asyncio.gather(
        harness.accounts.confirm_email_verification(token),
        harness.accounts.confirm_email_verification(token),
        return_exceptions=True,
    )
    refused = [r for r in results if isinstance(r, ApiError)]
    assert len(refused) == 1 and refused[0].code == "auth.token_invalid"
    assert harness.su.execute("SELECT count(*) FROM m02_tenancy.tenants").fetchone() == (1,)


async def test_email_token_unknown_used_wrong_purpose_or_disabled_user_is_token_invalid_expired_is_token_expired(  # noqa: E501
    harness: RealM01Harness,
) -> None:
    await open_signup(harness)
    confirm = harness.accounts.confirm_email_verification
    assert await code(confirm(SecretStr("never-issued"))) == "auth.token_invalid"
    assert await code(confirm(SecretStr(""))) == "auth.token_invalid"

    await harness.sign_up("used@example.com")
    used = harness.emailed_token("used@example.com", "verify_email")
    assert used is not None
    await confirm(used)
    assert await code(confirm(used)) == "auth.token_invalid"

    await harness.member("reset@example.com", "A", "viewer")
    await harness.request_password_reset("reset@example.com")
    reset = harness.emailed_token("reset@example.com", "reset_password")
    assert reset is not None
    assert await code(confirm(reset)) == "auth.token_invalid"  # wrong purpose

    await harness.sign_up("off@example.com")
    off = harness.emailed_token("off@example.com", "verify_email")
    assert off is not None
    harness.su.execute(
        "UPDATE m01_identity.users SET disabled_at = now() WHERE email = 'off@example.com'"
    )
    assert await code(confirm(off)) == "auth.token_invalid"

    await harness.sign_up("late@example.com")
    late = harness.emailed_token("late@example.com", "verify_email")
    assert late is not None
    await harness.advance(timedelta(hours=24))
    assert await code(confirm(late)) == "auth.token_expired"
    try:
        await confirm(late)
    except ApiError as exc:
        assert exc.status == 410
    assert await code(confirm(used)) == "auth.token_invalid"


async def test_wrong_purpose_token_is_not_burned(harness: RealM01Harness) -> None:
    await open_signup(harness)
    await harness.sign_up("ana@example.com")
    token = harness.emailed_token("ana@example.com", "verify_email")
    assert token is not None
    refused = harness.accounts.confirm_password_reset(token, SecretStr(NEW_PASSWORD))
    assert await code(refused) == "auth.token_invalid"
    assert await harness.confirm_email(token) is not None


async def test_new_email_token_deletes_older_unused_tokens_of_the_same_purpose(
    harness: RealM01Harness,
) -> None:
    await harness.set_email_configured(True)
    await harness.member("ana@example.com", "A", "viewer")
    await harness.request_password_reset("ana@example.com")
    first = harness.emailed_token("ana@example.com", "reset_password")
    await harness.request_password_reset("ana@example.com")
    second = harness.emailed_token("ana@example.com", "reset_password")
    assert first is not None and second is not None
    assert [t[1] for t in tokens(harness, "ana@example.com", "password_reset")] == [
        sha(second.get_secret_value())
    ]
    refused = harness.accounts.confirm_password_reset(first, SecretStr(NEW_PASSWORD))
    assert await code(refused) == "auth.token_invalid"


# --- password reset ---------------------------------------------------------------------------


async def test_reset_request_without_email_delivery_returns_and_sends_nothing(
    harness: RealM01Harness,
) -> None:
    await harness.member("ana@example.com", "A", "viewer")
    await harness.set_email_configured(False)
    await harness.request_password_reset("ana@example.com")
    assert tokens(harness, "ana@example.com", "password_reset") == []
    assert harness.observability.outbox == []


async def test_password_reset_sent_to_unverified_account_and_does_not_verify_it(
    harness: RealM01Harness,
) -> None:
    await harness.set_email_configured(True)
    await harness.user("ana@example.com", verified=False)
    await harness.request_password_reset("ana@example.com")
    token = harness.emailed_token("ana@example.com", "reset_password")
    assert token is not None
    await harness.confirm_password_reset(token, NEW_PASSWORD)
    assert users(harness, "ana@example.com")[0][5] is None
    assert await code(harness.login_with_password("ana@example.com", NEW_PASSWORD)) == (
        "auth.email_not_verified"
    )


async def test_password_reset_confirm_refuses_weak_and_overlong_passwords_and_keeps_the_token(
    harness: RealM01Harness,
) -> None:
    await harness.set_email_configured(True)
    await harness.member("ana@example.com", "A", "viewer")
    await harness.request_password_reset("ana@example.com")
    token = harness.emailed_token("ana@example.com", "reset_password")
    assert token is not None
    confirm = harness.accounts.confirm_password_reset
    assert await code(confirm(token, SecretStr("short"))) == "auth.weak_password"
    assert await code(confirm(token, SecretStr("p" * 257))) == "request.validation"
    await confirm(token, SecretStr(NEW_PASSWORD))  # neither refusal burned it


# --- login ------------------------------------------------------------------------------------


def attempt_hashes(harness: RealM01Harness, email: str) -> list[str]:
    rows = harness.su.execute(
        "SELECT a.attempt_hash FROM m01_identity.second_factor_attempts a "
        "JOIN m01_identity.users u ON u.id = a.user_id WHERE lower(u.email) = lower(%s)",
        (email,),
    ).fetchall()
    return [r[0] for r in rows]


async def test_enrolled_two_factor_user_password_login_answers_an_attempt_and_no_session(
    harness: RealM01Harness,
) -> None:
    """oaf-api#228 retires the 503 that stood in for the challenge (the guard formerly at
    ``accounts.py:713``): an enrolled user can log in, and the first step mints nothing."""
    await harness.user("tf@example.com", two_factor=True)
    await harness.member("tf@example.com", "A", "viewer")
    result = await harness.accounts.login_with_password("tf@example.com", SecretStr(PASSWORD))
    assert isinstance(result, accounts_module.SecondFactorChallenge)
    attempt = result.attempt_id.get_secret_value()
    assert len(attempt) >= 43
    assert live_sessions(harness, "tf@example.com") == 0
    assert families(harness, "tf@example.com") == 0
    # The attempt id is a bearer value: only its sha256 is kept.
    assert attempt_hashes(harness, "tf@example.com") == [
        hashlib.sha256(attempt.encode()).hexdigest()
    ]


async def test_enrolled_two_factor_wrong_password_is_invalid_credentials(
    harness: RealM01Harness,
) -> None:
    await harness.user("tf@example.com", two_factor=True)
    await harness.member("tf@example.com", "A", "viewer")
    before = await harness.counter("failed_logins")
    refused = harness.accounts.login_with_password("tf@example.com", SecretStr("wrong-password-9"))
    assert await code(refused) == "auth.invalid_credentials"
    assert await harness.counter("failed_logins") == before + 1


async def test_enrolled_two_factor_redirect_login_answers_an_attempt_and_no_session(
    harness: RealM01Harness,
) -> None:
    await harness.user("tf@example.com", two_factor=True)
    await harness.member("tf@example.com", "A", "viewer")
    handoff = await harness.handoff("tf@example.com", "v-1")
    result = await harness.accounts.complete_login(handoff, SecretStr("v-1"))
    assert isinstance(result, accounts_module.SecondFactorChallenge)
    assert live_sessions(harness, "tf@example.com") == 0
    assert families(harness, "tf@example.com") == 0
    # The second step records how the first was made: the provider, not "password".
    session = await harness.complete_second_factor(
        result.attempt_id.get_secret_value(), harness.totp("tf@example.com")
    )
    ctx = await harness.resolve(session)
    method = harness.su.execute(
        "SELECT auth_method FROM oaf.credentials WHERE subject_id = %s AND kind = 'session'",
        (uuid.UUID(hex=ctx.actor.id.partition("_")[2]),),
    ).fetchone()
    assert method is not None and method[0] == "google"


async def test_complete_login_is_one_statement_and_burns_the_code_on_verifier_mismatch(
    harness: RealM01Harness,
) -> None:
    await harness.member("ana@example.com", "A", "viewer")
    complete = harness.accounts.complete_login
    empty = await harness.handoff("ana@example.com", "v-1")
    assert await code(complete(empty, SecretStr(""))) == "auth.verifier_mismatch"
    assert await code(complete(empty, SecretStr("v-1"))) == "auth.handoff_invalid"  # burned
    wrong = await harness.handoff("ana@example.com", "v-2")
    assert await code(complete(wrong, SecretStr("v-3"))) == "auth.verifier_mismatch"
    assert await code(complete(wrong, SecretStr("v-2"))) == "auth.handoff_invalid"
    late = await harness.handoff("ana@example.com", "v-4")
    harness.su.execute(
        "UPDATE m01_identity.login_attempts SET handoff_issued_at = now() - interval '61 seconds' "
        "WHERE handoff_code_hash = %s",
        (sha(late.get_secret_value()),),
    )
    assert await code(complete(late, SecretStr("v-4"))) == "auth.handoff_invalid"
    # No user on the attempt, a disabled user, an unverified user.
    orphan = await harness.handoff("ana@example.com", "v-5")
    harness.su.execute(
        "UPDATE m01_identity.login_attempts SET user_id = NULL WHERE handoff_code_hash = %s",
        (sha(orphan.get_secret_value()),),
    )
    assert await code(complete(orphan, SecretStr("v-5"))) == "auth.handoff_invalid"
    await harness.user("unv@example.com", verified=False)
    unverified = await harness.handoff("unv@example.com", "v-6")
    assert await code(complete(unverified, SecretStr("v-6"))) == "auth.email_not_verified"
    await harness.member("off@example.com", "A", "viewer")
    harness.su.execute(
        "UPDATE m01_identity.users SET disabled_at = now() WHERE email = 'off@example.com'"
    )
    disabled = await harness.handoff("off@example.com", "v-7")
    assert await code(complete(disabled, SecretStr("v-7"))) == "auth.handoff_invalid"
    good = await harness.handoff("ana@example.com", "v-8")
    assert (await complete(good, SecretStr("v-8"))).access_token


async def test_login_chooses_newest_family_tenant_else_lowest_active_membership(
    harness: RealM01Harness,
) -> None:
    for label in ("A", "B", "C"):
        await harness.member("ana@example.com", label, "viewer")
    label_of = {uuid.UUID(hex=harness.tenant(x).partition("_")[2]): x for x in ("A", "B", "C")}
    by_membership = [
        label_of[row[1]]
        for row in harness.su.execute(
            "SELECT m.id, m.tenant_id FROM oaf.memberships m JOIN m01_identity.users u "
            "ON u.id = m.user_id WHERE u.email = 'ana@example.com' ORDER BY m.id"
        ).fetchall()
    ]
    lowest, second = by_membership[0], by_membership[1]

    async def tenant_of_login() -> str:
        outcome = await harness.login_with_password("ana@example.com", PASSWORD)
        assert outcome.session is not None
        return (await harness.resolve(outcome.session)).tenant_id

    # No family yet: the lowest active membership.
    assert await tenant_of_login() == harness.tenant(lowest)
    # The newest family is now in `second`: a login goes back there while it is active.
    await harness.login("ana@example.com", second)
    assert await tenant_of_login() == harness.tenant(second)
    await harness.set_tenant(second, state="suspended")
    assert await tenant_of_login() == harness.tenant(lowest)
    # Only deleted or suspended memberships left: nothing to sign into.
    for label in ("A", "B", "C"):
        if label != second:
            await harness.set_tenant(label, state="deleted")
    assert await code(harness.login_with_password("ana@example.com", PASSWORD)) == (
        "auth.membership_not_found"
    )


async def test_failed_login_audit_names_no_email_or_password(harness: RealM01Harness) -> None:
    await harness.member("ana@example.com", "A", "viewer")
    await code(harness.login_with_password("ana@example.com", "planted-wrong-pass"))
    [entry] = harness.observability.entries(None)
    assert (entry.actor.kind, entry.actor.id, entry.action) == (
        "system",
        "oaf-auth",
        "login_failed",
    )
    assert (entry.target_kind, entry.target_id) == ("login", "password")
    assert entry.after == {"method": "password", "reason": "auth.invalid_credentials"}
    assert "ana@example.com" not in repr(entry) and "planted-wrong-pass" not in repr(entry)


@pytest.mark.parametrize("which", ["record_audit", "record_installation_audit"])
async def test_login_audit_failure_revokes_new_session_and_family(
    harness: RealM01Harness, which: str
) -> None:
    await harness.member("ana@example.com", "A", "viewer")
    # An earlier login in another family: the failed one takes back what it minted and nothing
    # else (M01 section 3; amendment 25), so this one must survive.
    earlier = await harness.login("ana@example.com")
    before = families_of(harness, "ana@example.com")
    assert (live_sessions(harness, "ana@example.com"), len(before)) == (1, 1)
    harness.observability.fail_next(which, "audit.context_mismatch")
    password = PASSWORD if which == "record_audit" else "planted-wrong-pass"
    with pytest.raises(ApiError) as refused:
        await harness.accounts.login_with_password("ana@example.com", SecretStr(password))
    assert (refused.value.code, refused.value.status) == ("platform.unavailable", 503)
    assert live_sessions(harness, "ana@example.com") == 1
    assert families_of(harness, "ana@example.com") == before
    assert (await harness.resolve(earlier)).actor.kind == "user"
    if which == "record_audit":
        # The new login's family exists and is revoked whole: its refresh token and its session.
        [(new_family, refresh_revoked, sessions_total, sessions_live)] = harness.su.execute(
            "SELECT r.family_id, bool_and(r.revoked), "
            " (SELECT count(*) FROM oaf.credentials c WHERE c.refresh_family_id = r.family_id "
            "  AND c.kind = 'session'), "
            " (SELECT count(*) FROM oaf.credentials c WHERE c.refresh_family_id = r.family_id "
            "  AND c.kind = 'session' AND NOT c.revoked) "
            "FROM m01_identity.refresh_tokens r JOIN m01_identity.users u ON u.id = r.user_id "
            "WHERE u.email = 'ana@example.com' AND r.family_id <> ALL(%s) GROUP BY r.family_id",
            (list(before),),
        ).fetchall()
        assert (refresh_revoked, sessions_total, sessions_live) == (True, 1, 0)
        assert new_family not in before


async def test_login_audit_failure_still_answers_503_when_the_revocation_fails(
    harness: RealM01Harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Fail closed: a revocation that cannot run still leaves no token in the answer."""
    await harness.member("ana@example.com", "A", "viewer")

    tried: list[uuid.UUID] = []

    async def broken(family_id: uuid.UUID) -> None:
        tried.append(family_id)
        raise RuntimeError("database gone")

    monkeypatch.setattr(harness.sessions, "revoke_family_now", broken)
    harness.observability.fail_next("record_audit", "audit.context_mismatch")
    with pytest.raises(ApiError) as refused:
        await harness.accounts.login_with_password("ana@example.com", SecretStr(PASSWORD))
    assert (refused.value.code, refused.value.status) == ("platform.unavailable", 503)
    # The revocation was attempted, once, for the family this login minted.
    [(minted,)] = harness.su.execute(
        "SELECT r.family_id FROM m01_identity.refresh_tokens r "
        "JOIN m01_identity.users u ON u.id = r.user_id WHERE u.email = 'ana@example.com'"
    ).fetchall()
    assert tried == [minted]


async def test_password_reset_revokes_every_session_and_family_in_the_same_transaction(
    harness: RealM01Harness,
) -> None:
    await harness.set_email_configured(True)
    await harness.member("ana@example.com", "A", "viewer")
    await harness.member("ana@example.com", "B", "viewer")
    await harness.login("ana@example.com", "A")
    await harness.login("ana@example.com", "B")
    assert live_sessions(harness, "ana@example.com") == 2
    await harness.request_password_reset("ana@example.com")
    token = harness.emailed_token("ana@example.com", "reset_password")
    assert token is not None
    await harness.confirm_password_reset(token, NEW_PASSWORD)
    assert (live_sessions(harness, "ana@example.com"), families(harness, "ana@example.com")) == (
        0,
        0,
    )


# --- the database clock -----------------------------------------------------------------------


def db_now(harness: RealM01Harness) -> datetime:
    row = harness.su.execute("SELECT now()").fetchone()
    assert row is not None
    return row[0]


@pytest.mark.parametrize("skew", [timedelta(days=2), -timedelta(days=2)], ids=["ahead", "behind"])
async def test_email_token_expiry_and_failed_login_window_use_database_clock(
    harness: RealM01Harness, monkeypatch: pytest.MonkeyPatch, skew: timedelta
) -> None:
    """A process clock two days off moves no expiry and no counter window (oaf-api#170).

    ``accounts.py``'s ``datetime`` is skewed, so a reinstated ``datetime.now()`` anywhere in the
    module puts two days into a row: a token's ``expires_at`` lands outside the 24 hours measured
    on the database around the write, and a failed login's counter window outside the minute.
    """

    class _Skewed(datetime):
        @classmethod
        def now(cls, tz: tzinfo | None = None) -> datetime:
            return datetime.now(tz) + skew

    monkeypatch.setattr(accounts_module, "datetime", _Skewed)
    await open_signup(harness)
    day = timedelta(hours=24)

    before = db_now(harness)
    await harness.sign_up("ana@example.com")
    after = db_now(harness)
    [(expires,)] = harness.su.execute(
        "SELECT t.expires_at FROM m01_identity.email_tokens t JOIN m01_identity.users u "
        "ON u.id = t.user_id WHERE u.email = 'ana@example.com' AND t.purpose = 'verify_email'"
    ).fetchall()
    assert before + day <= expires <= after + day, (before, expires, after)

    await harness.member("bo@example.com", "A", "viewer")
    before = db_now(harness)
    await harness.request_password_reset("bo@example.com")
    after = db_now(harness)
    [(expires,)] = harness.su.execute(
        "SELECT t.expires_at FROM m01_identity.email_tokens t JOIN m01_identity.users u "
        "ON u.id = t.user_id WHERE u.email = 'bo@example.com' AND t.purpose = 'password_reset'"
    ).fetchall()
    assert before + day <= expires <= after + day, (before, expires, after)

    # Expiry is compared on the database too: one second past it on the database clock is
    # expired, whatever this process believes.
    token = harness.emailed_token("bo@example.com", "reset_password")
    assert token is not None
    harness.su.execute(
        "UPDATE m01_identity.email_tokens SET expires_at = now() - interval '1 second' "
        "WHERE hash = %s",
        (sha(token.get_secret_value()),),
    )
    assert await code(harness.confirm_password_reset(token, NEW_PASSWORD)) == "auth.token_expired"

    window = "SELECT date_trunc('minute', now())"
    first = harness.su.execute(window).fetchone()
    await code(harness.login_with_password("bo@example.com", "planted-wrong-pass"))
    last = harness.su.execute(window).fetchone()
    assert first is not None and last is not None
    counted = harness.su.execute(
        "SELECT window_start FROM m01_identity.auth_counters WHERE name = 'failed_logins'"
    ).fetchall()
    assert len(counted) == 1 and first[0] <= counted[0][0] <= last[0], (counted, first, last)


# --- invited sign-up --------------------------------------------------------------------------


async def test_invited_signup_accepts_only_with_the_token_and_rechecks_expiry_at_confirmation(
    harness: RealM01Harness,
) -> None:
    await harness.set_email_configured(
        True
    )  # sign-up stays invite_only: the invitation bypasses it
    team = await harness.team("A", "editors", [])
    owner = "owner@example.com"
    await harness.member(owner, "A", "owner")
    by = await harness.member_context(owner, "A")
    view = await harness.identity.create_invitation(by, "bo@example.com", "builder", [team])
    sent = [m for m in harness.observability.outbox if m.template == "invitation"]
    invitation = SecretStr(sent[-1].params["link"].partition("#token=")[2])

    # Without the token, a matching email joins nothing (and the policy is closed).
    assert await code(harness.sign_up("bo@example.com")) == "auth.signup_closed"
    # With another address the check refuses at sign-up.
    refused = harness.sign_up("eve@example.com", invitation_token=invitation)
    assert await code(refused) == "auth.invitation_email_mismatch"

    await harness.sign_up("bo@example.com", invitation_token=invitation)
    [verify] = tokens(harness, "bo@example.com", "verify_email")
    assert verify[6] == sha(invitation.get_secret_value())
    token = harness.emailed_token("bo@example.com", "verify_email")
    assert token is not None
    verified = await harness.accounts.confirm_email_verification(token)
    assert (verified.workspace, verified.invitation_error) == (None, None)
    rows = harness.su.execute(
        "SELECT m.tenant_id, m.role, tm.team_id FROM oaf.memberships m "
        "JOIN m01_identity.users u ON u.id = m.user_id "
        "LEFT JOIN m01_identity.team_members tm ON tm.membership_id = m.id "
        "WHERE u.email = 'bo@example.com'"
    ).fetchall()
    assert [(r[0].hex, r[1], r[2].hex) for r in rows] == [
        (harness.tenant("A").partition("_")[2], "builder", team.partition("_")[2])
    ]
    assert view.invitation_id

    # Expired between signUp and confirmation: the email is still verified, no workspace, and the
    # 200 carries the code.
    await harness.identity.create_invitation(by, "cy@example.com", "viewer")
    sent = [m for m in harness.observability.outbox if m.template == "invitation"]
    late = SecretStr(sent[-1].params["link"].partition("#token=")[2])
    await harness.sign_up("cy@example.com", invitation_token=late)
    harness.su.execute(
        "UPDATE m01_identity.invitations SET expires_at = now() - interval '1 second' "
        "WHERE email = 'cy@example.com'"
    )
    cy_token = harness.emailed_token("cy@example.com", "verify_email")
    assert cy_token is not None
    verified = await harness.accounts.confirm_email_verification(cy_token)
    assert (verified.workspace, verified.invitation_error) == (None, "auth.invitation_expired")
    assert users(harness, "cy@example.com")[0][5] is not None
    assert harness.su.execute(
        "SELECT count(*) FROM oaf.memberships m JOIN m01_identity.users u ON u.id = m.user_id "
        "WHERE u.email = 'cy@example.com'"
    ).fetchone() == (0,)

    # Revoked at sign-up time: refused there.
    await harness.identity.create_invitation(by, "di@example.com", "viewer")
    sent = [m for m in harness.observability.outbox if m.template == "invitation"]
    revoked = SecretStr(sent[-1].params["link"].partition("#token=")[2])
    harness.su.execute(
        "UPDATE m01_identity.invitations SET revoked_at = now() WHERE email = 'di@example.com'"
    )
    refused = harness.sign_up("di@example.com", invitation_token=revoked)
    assert await code(refused) == "auth.invitation_invalid"


# --- the routes -------------------------------------------------------------------------------


def _client(harness: RealM01Harness) -> httpx.AsyncClient:
    app = create_auth_app(
        Settings(allowed_origins=[UI_ORIGIN]), sessions=harness.sessions, accounts=harness.accounts
    )
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="https://api.example.com"
    )


async def test_password_reset_request_answers_the_same_for_a_known_and_an_unknown_address(
    harness: RealM01Harness,
) -> None:
    await harness.set_email_configured(True)
    await harness.member("ana@example.com", "A", "viewer")
    async with _client(harness) as client:
        known = await client.post("/v1/auth/password-reset", json={"email": "ana@example.com"})
        unknown = await client.post("/v1/auth/password-reset", json={"email": "no@example.com"})
    assert (known.status_code, unknown.status_code) == (202, 202)
    assert known.content == unknown.content
    assert dict(known.headers).keys() == dict(unknown.headers).keys()
    assert harness.emailed_token("ana@example.com", "reset_password") is not None
    assert harness.emailed_token("no@example.com", "reset_password") is None


async def test_password_reset_request_does_its_work_after_the_response(
    harness: RealM01Harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The handler schedules the work rather than awaiting it: a reset that blocks is still
    answered first, so the time to the 202 cannot depend on the address."""
    order: list[str] = []

    async def slow(email: str) -> None:
        order.append("work")

    monkeypatch.setattr(harness.accounts, "request_password_reset", slow)
    app = create_auth_app(
        Settings(allowed_origins=[UI_ORIGIN]), sessions=harness.sessions, accounts=harness.accounts
    )

    async def app_recording(scope: Any, receive: Any, send: Any) -> None:
        async def sending(message: Any) -> None:
            if message["type"] == "http.response.start":
                order.append("response")
            await send(message)

        await app(scope, receive, sending)

    transport = httpx.ASGITransport(app=app_recording)
    async with httpx.AsyncClient(transport=transport, base_url="https://api.example.com") as c:
        reply = await c.post("/v1/auth/password-reset", json={"email": "ana@example.com"})
    assert reply.status_code == 202
    assert order == ["response", "work"]


async def test_sign_up_route_answers_202_for_a_verified_address(harness: RealM01Harness) -> None:
    await open_signup(harness)
    await harness.member("ana@example.com", "A", "viewer")
    body = {"email": "ana@example.com", "password": LONG_ENOUGH, "name": "A", "language": "en"}
    async with _client(harness) as client:
        taken = await client.post("/v1/auth/sign-up", json=body)
        fresh = await client.post("/v1/auth/sign-up", json={**body, "email": "bo@example.com"})
    assert (taken.status_code, taken.json()) == (202, {"verification": "sent"})
    assert (fresh.status_code, fresh.json()) == (202, {"verification": "sent"})


async def test_login_routes_set_the_cookie_and_never_echo_the_password(
    harness: RealM01Harness,
) -> None:
    await harness.member("ana@example.com", "A", "viewer")
    headers = {"Origin": UI_ORIGIN, "X-OAF-Auth": "1"}
    async with _client(harness) as client:
        good = await client.post(
            "/v1/auth/login/password",
            headers=headers,
            json={"email": " ANA@example.com ", "password": PASSWORD},
        )
        bad = await client.post(
            "/v1/auth/login/password",
            headers=headers,
            json={"email": "ana@example.com", "password": "planted-wrong-pass"},
        )
        malformed = await client.post(
            "/v1/auth/login/password", headers=headers, json={"email": "ana@example.com"}
        )
    assert good.status_code == 200 and good.json()["access_token"].startswith("oafs_ten_")
    assert "__Secure-oaf_refresh=" in good.headers["set-cookie"]
    assert (bad.status_code, bad.json()["error"]["code"]) == (401, "auth.invalid_credentials")
    assert "set-cookie" not in bad.headers
    assert (malformed.status_code, malformed.json()["error"]["code"]) == (400, "request.validation")
    for reply in (bad, malformed):
        assert "planted-wrong-pass" not in reply.text and PASSWORD not in reply.text
    assert "planted-wrong-pass" not in harness.logs() and PASSWORD not in harness.logs()


async def test_email_verification_route_shape(harness: RealM01Harness) -> None:
    await open_signup(harness)
    await harness.sign_up("ana@example.com")
    token = harness.emailed_token("ana@example.com", "verify_email")
    assert token is not None
    async with _client(harness) as client:
        ok = await client.post(
            "/v1/auth/email-verification", json={"token": token.get_secret_value()}
        )
        again = await client.post(
            "/v1/auth/email-verification", json={"token": token.get_secret_value()}
        )
    assert ok.status_code == 200
    assert set(ok.json()) == {"workspace"}
    assert ok.json()["workspace"]["state"] == "setting_up"
    assert (again.status_code, again.json()["error"]["code"]) == (400, "auth.token_invalid")


async def test_sign_up_route_does_the_same_work_before_the_response_for_every_address(
    harness: RealM01Harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The time to the 202 cannot depend on the address: for a verified address and a new one
    alike, the only account-independent half runs before the response, and the half that reads
    the account (and writes the token and sends the mail) runs after it. Pinned by the order of
    the awaited calls, not by a wall clock."""
    await open_signup(harness)
    await harness.member("ana@example.com", "A", "viewer")  # verified
    order: list[str] = []
    check, complete = harness.accounts.check_sign_up, harness.accounts.complete_sign_up

    async def checking(*args: Any) -> Any:
        order.append("check")
        return await check(*args)

    async def completing(accepted: Any) -> None:
        order.append("complete")
        await complete(accepted)

    monkeypatch.setattr(harness.accounts, "check_sign_up", checking)
    monkeypatch.setattr(harness.accounts, "complete_sign_up", completing)
    app = create_auth_app(
        Settings(allowed_origins=[UI_ORIGIN]), sessions=harness.sessions, accounts=harness.accounts
    )

    async def app_recording(scope: Any, receive: Any, send: Any) -> None:
        async def sending(message: Any) -> None:
            if message["type"] == "http.response.start":
                order.append("response")
            await send(message)

        await app(scope, receive, sending)

    transport = httpx.ASGITransport(app=app_recording)
    replies = []
    async with httpx.AsyncClient(transport=transport, base_url="https://api.example.com") as c:
        for email in ("ana@example.com", "new@example.com"):
            order.clear()
            body = {"email": email, "password": LONG_ENOUGH, "name": "N", "language": "en"}
            replies.append(await c.post("/v1/auth/sign-up", json=body))
            assert order == ["check", "response", "complete"], email
    assert [r.status_code for r in replies] == [202, 202]
    assert replies[0].content == replies[1].content
    assert harness.emailed_token("ana@example.com", "verify_email") is None
    assert harness.emailed_token("new@example.com", "verify_email") is not None


async def test_verification_link_is_refused_once_the_user_is_verified(
    harness: RealM01Harness,
) -> None:
    """A verify link that outlives the verification -- clicked again, or minted by a sign-up that
    raced the confirmation -- answers auth.token_invalid and changes neither the password nor the
    workspaces."""
    await open_signup(harness)
    await harness.accounts.sign_up("ana@example.com", SecretStr("first-password-1"), "Ana", "en")
    token = harness.emailed_token("ana@example.com", "verify_email")
    assert token is not None
    await harness.confirm_email(token)
    before = users(harness, "ana@example.com")[0][4]
    tenants = harness.su.execute("SELECT count(*) FROM m02_tenancy.tenants").fetchone()
    assert tenants == (1,)

    assert await code(harness.accounts.confirm_email_verification(token)) == "auth.token_invalid"

    # A live token planted after the verification, as a racing sign-up would leave one.
    late = "late-token-value"
    harness.su.execute(
        "INSERT INTO m01_identity.email_tokens (hash, user_id, purpose, expires_at, "
        "pending_password_hash, pending_name, pending_language) "
        "SELECT %s, id, 'verify_email', now() + interval '1 hour', %s, 'Eve', 'es' "
        "FROM m01_identity.users WHERE email = 'ana@example.com'",
        (sha(late), PasswordHasher().hash("attacker-password-1")),
    )
    refused = harness.accounts.confirm_email_verification(SecretStr(late))
    assert await code(refused) == "auth.token_invalid"
    assert users(harness, "ana@example.com")[0][2:5] == ("Ana", "en", before)
    assert harness.su.execute("SELECT count(*) FROM m02_tenancy.tenants").fetchone() == (1,)
    assert (await harness.login_with_password("ana@example.com", "first-password-1")).session


async def test_password_reset_burns_live_verify_links(harness: RealM01Harness) -> None:
    """A reset of an unverified account burns its verify links, so an old link cannot later replace
    the password the reset just set."""
    await open_signup(harness)
    await harness.accounts.sign_up("ana@example.com", SecretStr("first-password-1"), "Ana", "en")
    verify = harness.emailed_token("ana@example.com", "verify_email")
    await harness.request_password_reset("ana@example.com")
    reset = harness.emailed_token("ana@example.com", "reset_password")
    assert verify is not None and reset is not None
    await harness.confirm_password_reset(reset, NEW_PASSWORD)
    assert await code(harness.accounts.confirm_email_verification(verify)) == "auth.token_invalid"
