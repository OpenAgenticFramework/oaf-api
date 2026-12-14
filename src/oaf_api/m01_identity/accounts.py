# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Accounts: sign-up, email verification, password login, the redirect handoff and password reset
(M01 section 3, the ``/v1/auth/*`` rows; oaf-api#128).

Only ``oaf-auth`` runs this, as ``oaf_auth``, in ``no_tenant_transaction``s: none of the tables it
touches is behind the tenant wall and no request it serves carries a credential. The tenant a login
signs into comes from A136 (``oaf.login_memberships``), and the session from ``SessionService``,
which is the only caller of ``oaf.mint_session``.

The rulings this file implements, each answering a question an attacker asks:

* **No account oracle.** ``signUp`` answers 202 whatever the address, and computes one password hash
  on every path, a verified address included. ``requestPasswordReset`` answers 202 before it reads
  anything: the route does the write and the mail after the response (ruled 2026-11-03).
* **Pre-hijack.** A sign-up never changes an existing user. Each ``verify_email`` token carries the
  password hash, name and language of whoever caused it to be sent, and only the clicked token's
  values are applied. An unverified account never holds a session, so a link sets only the password
  its sender chose.
* **One argon2 verification on every login path.** An unknown address or a user with no password is
  verified against a dummy hash made at start-up by the same ``PasswordHasher()``; a disabled
  user's real hash is verified before the refusal. The password is checked before
  ``auth.email_not_verified``, so an unverified address is not confirmed to someone without it.
* **Tokens are bearer values.** A token is ``secrets.token_urlsafe(32)``, stored only as its sha256
  hex, single use through one ``UPDATE`` that also checks purpose, expiry and a live user; a token
  of the wrong purpose is never burned. Links carry the token in the fragment, never the query.
* **Nothing secret is logged.** No log line here names an email address, a password, a token or a
  hash; the failed-login audit records the method and the reason key only.
* **An enrolled user's login stops for the second factor** (oaf-api#228). ``loginWithPassword`` and
  ``completeLogin`` answer an attempt id in place of a session once the first step has passed, and
  ``completeSecondFactor`` mints the session only for a good code. The attempt id is a bearer
  value: stored as its sha256 alone, five minutes on the database clock, single use, and a
  consumed, expired or unknown one all answer ``auth.token_expired``.
"""

import asyncio
import hashlib
import hmac
import logging
import secrets
import uuid
from collections.abc import Callable
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal, Protocol

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m13_observability import AuditLog, Email
from oaf_kernel.db.scope import no_tenant_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, new_id
from oaf_kernel.internal.idempotency import idempotency_key
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_api.m01_identity import invitation_code
from oaf_api.m01_identity.bearer import bearer_hash
from oaf_api.m01_identity.reset_token import admin_reset_membership
from oaf_api.m01_identity.sessions import (
    MintedSession,
    RecordedOrigins,
    SecondFactorDue,
    SessionService,
    ui_link,
)
from oaf_api.m01_identity.two_factor import FAILURE_LIMIT as SECOND_FACTOR_FAILURE_LIMIT
from oaf_api.m01_identity.two_factor import METHOD as SECOND_FACTOR_METHOD
from oaf_api.m01_identity.two_factor import FactorCheck, Verdict

logger = logging.getLogger(__name__)

# M01 section 3: 12 to 256 code points, never trimmed.
PASSWORD_MIN = 12
PASSWORD_MAX = 256
EMAIL_MAX = 320
NAME_MAX = 200
TOKEN_MAX = 512  # bounds the work on an attacker-supplied value; a real token is 43 or 78 chars
LANGUAGES = ("en", "es")
VERIFY_LINK = "/auth/verify-email#token={token}"
RESET_LINK = "/auth/reset-password#token={token}"
SYSTEM_ACTOR = Actor(kind="system", id="oaf-auth")
PASSWORD_CHANGED_ACTION = "identity.user.password_changed"

# M01 section 5's statuses for the codes this module raises. ``request.validation`` is 400 here,
# as the contract gives it for an over-long password (M1's member routes answer 422 for theirs).
_STATUS = {
    "auth.invalid_credentials": 401,
    "auth.email_not_verified": 403,
    "auth.signup_closed": 403,
    "auth.signup_domain_not_allowed": 403,
    "auth.weak_password": 400,
    "auth.handoff_invalid": 400,
    "auth.verifier_mismatch": 400,
    "auth.membership_not_found": 404,
    "auth.invitation_invalid": 404,
    "auth.invitation_expired": 410,
    "auth.invitation_email_mismatch": 403,
    "auth.token_invalid": 400,
    "auth.token_expired": 410,
    "auth.second_factor_invalid": 401,
    "auth.unauthenticated": 401,
    "auth.current_password_invalid": 400,
    # One refusal for every reason an invitation code does not verify: unknown email, wrong
    # password, wrong or used-up code, no usable invitation, or an invitation without a code.
    "auth.invitation_code_invalid": 400,
    "request.validation": 400,
    "platform.unavailable": 503,
}

# A137 and A138 raise these (class OA, as A2 does).
_INVITATION_CODES = {
    "OA001": "auth.invitation_invalid",
    "OA002": "auth.invitation_expired",
    "OA003": "auth.invitation_email_mismatch",
}


def _err(code: str) -> ApiError:
    return ApiError(code, status=_STATUS.get(code, 400))


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _sqlstate(exc: DBAPIError) -> str | None:
    return getattr(exc.orig, "sqlstate", None)


class SignupKeys(Protocol):
    """``M03.create_tenant_key_for_signup``, reached over the internal listener (R23, T11)."""

    async def create_tenant_key_for_signup(self, lifecycle_id: str) -> str: ...


class PersonalTenancy(Protocol):
    """``M02.create_personal_tenant``, run on the verification's own transaction."""

    def joined(self, conn: AsyncConnection) -> AbstractAsyncContextManager[None]: ...

    async def create_personal_tenant(
        self,
        name: str,
        language: str,
        owner_user_id: str,
        setup_token_hash: str | None = None,
    ) -> Any: ...


@dataclass(frozen=True)
class SignInOptions:
    methods: list[str]
    sign_up: Literal["invite_only", "open"]


@dataclass(frozen=True)
class Workspace:
    membership_id: str
    state: Literal["setting_up", "active"]


@dataclass(frozen=True)
class AcceptedSignUp:
    """A sign-up that passed every check the 202 depends on; ``password`` stays a ``SecretStr``."""

    address: str
    password: SecretStr
    name: str
    language: str
    invitation_hash: str | None
    verification: Literal["sent", "not_configured"]


@dataclass(frozen=True)
class SecondFactorChallenge:
    """A login whose first step passed for an enrolled user: no session yet, only the attempt id
    ``completeSecondFactor`` takes. The id is a bearer value and stays a ``SecretStr``."""

    attempt_id: SecretStr


@dataclass(frozen=True)
class Verification:
    workspace: Workspace | None
    invitation_error: str | None = None


@dataclass
class _Verified:
    """What applying a burned ``verify_email`` token did, for the answer built after the commit."""

    invited: bool = False
    invitation_error: str | None = None
    lifecycle: str | None = None
    workspace_membership: str | None = None


# ---------------------------------------------------------------------------------------- SQL

_SETTINGS = text(
    "SELECT signup_mode, signup_email_domains, sign_in_providers "
    "FROM m01_identity.installation_auth_settings"
)
# Serialises sign-ups of one address. Namespace 4: 1 is users, 2 refresh families, 3 the setup
# token (A131).
_LOCK_EMAIL = text("SELECT pg_advisory_xact_lock(4, hashtext(lower(:email)))")
_USER_BY_EMAIL = text(
    "SELECT id, email, language, password_hash, email_verified_at, disabled_at "
    "FROM m01_identity.users WHERE lower(email) = lower(:email)"
)
_NEW_USER = text(
    "INSERT INTO m01_identity.users (email, name, language) VALUES (:email, :name, :language) "
    "RETURNING id"
)
_PASSWORD_METHOD = text(
    "INSERT INTO m01_identity.login_methods (user_id, provider, subject) "
    "VALUES (:user, 'password', :subject) ON CONFLICT DO NOTHING"
)
_NEW_VERIFY_TOKEN = text(
    "INSERT INTO m01_identity.email_tokens "
    "(hash, user_id, purpose, expires_at, invitation_token_hash, pending_password_hash, "
    " pending_name, pending_language) "
    "VALUES (:hash, :user, 'verify_email', now() + interval '24 hours', :invitation, :password, "
    " :name, :language) RETURNING id"
)
_DROP_UNUSED_RESETS = text(
    "DELETE FROM m01_identity.email_tokens "
    "WHERE user_id = :user AND purpose = 'password_reset' AND used_at IS NULL"
)
_NEW_RESET_TOKEN = text(
    "INSERT INTO m01_identity.email_tokens (hash, user_id, purpose, expires_at) "
    "VALUES (:hash, :user, 'password_reset', now() + interval '24 hours') RETURNING id"
)
# M01 section 1's single-use statement, word for word in its predicates.
# ``verify_email`` also requires a user not yet verified: a verify link that outlived the
# verification (a sign-up racing the confirmation, or a path that verifies without burning them)
# must not set a password or create a second workspace (review finding). It answers as an unknown
# token does.
_BURN_WHERE = (
    "UPDATE m01_identity.email_tokens t SET used_at = now() "
    "FROM m01_identity.users u "
    "WHERE {key} AND t.purpose = :purpose AND t.used_at IS NULL "
    "AND t.expires_at > now() AND u.id = t.user_id AND u.disabled_at IS NULL "
    "AND (t.purpose <> 'verify_email' OR u.email_verified_at IS NULL) "
    "RETURNING t.id, t.user_id, t.purpose, t.invitation_token_hash, t.pending_password_hash, "
    "t.pending_name, t.pending_language"
)
_BURN = text(_BURN_WHERE.format(key="t.hash = :hash"))
# The same single-use statement for the token an invitation code redeems, which the caller names
# by the id it read rather than by a value it was sent.
_BURN_BY_ID = text(_BURN_WHERE.format(key="t.id = :id"))
# One read, no write, when the burn matched nothing: only an unused, expired token of a live user
# is "expired"; everything else is "invalid".
_WHY_NOT = text(
    "SELECT (t.used_at IS NULL AND t.expires_at <= now() AND u.disabled_at IS NULL "
    "        AND (t.purpose <> 'verify_email' OR u.email_verified_at IS NULL)) AS expired "
    "FROM m01_identity.email_tokens t JOIN m01_identity.users u ON u.id = t.user_id "
    "WHERE t.hash = :hash AND t.purpose = :purpose"
)
_APPLY_PENDING = text(
    "UPDATE m01_identity.users SET password_hash = :password, name = :name, "
    "language = :language, email_verified_at = COALESCE(email_verified_at, now()) "
    "WHERE id = :user"
)
_BURN_OTHER_VERIFY = text(
    "UPDATE m01_identity.email_tokens SET used_at = now() "
    "WHERE user_id = :user AND purpose = 'verify_email' AND used_at IS NULL"
)
_BURN_OTHER_RESETS = text(
    "UPDATE m01_identity.email_tokens SET used_at = now() "
    "WHERE user_id = :user AND purpose = 'password_reset' AND used_at IS NULL"
)
# An admin-minted reset's three refusals, read again at redemption (oaf-api#267): the account must
# still hold the membership the link was minted for, belong to no other tenant, not be the operator
# and have no second factor enrolled -- the definer's rule at mint, against the state now. The
# memberships come through A136, the one read of every tenant's memberships this login holds.
_RESET_LINK_STILL_ALLOWED = text(
    "SELECT EXISTS (SELECT 1 FROM oaf.login_memberships(:user) m WHERE m.membership_id = :m) "
    "AND NOT EXISTS (SELECT 1 FROM oaf.login_memberships(:user) m "
    "                 WHERE m.tenant_id IS DISTINCT FROM "
    "                       (SELECT o.tenant_id FROM oaf.login_memberships(:user) o "
    "                         WHERE o.membership_id = :m)) "
    "AND NOT EXISTS (SELECT 1 FROM m01_identity.operators o WHERE o.user_id = :user) "
    "AND NOT EXISTS (SELECT 1 FROM m01_identity.two_factor f "
    "                 WHERE f.user_id = :user AND f.enrolled_at IS NOT NULL)"
)
_SET_PASSWORD = text("UPDATE m01_identity.users SET password_hash = :password WHERE id = :user")
_SAVEPOINT = text("SAVEPOINT accept_invitation")
_ROLLBACK_TO_SAVEPOINT = text("ROLLBACK TO SAVEPOINT accept_invitation")
_RELEASE_SAVEPOINT = text("RELEASE SAVEPOINT accept_invitation")
_CHECK_INVITATION = text("SELECT oaf.check_signup_invitation(:hash, :email)")
_ACCEPT_AT_SIGNUP = text("SELECT oaf.accept_invitation_at_signup(:user, :hash)")
_LOGIN_MEMBERSHIPS = text(
    "SELECT membership_id, tenant_id, role, state FROM oaf.login_memberships(:user)"
)
# ``pending_hash``: an unverified sign-up's password lives only on its verify token until the link
# is clicked (pre-hijack), so that is what the password is checked against for such a user -- the
# newest live token's, one hash, so a match can answer auth.email_not_verified and a miss
# auth.invalid_credentials, with the password checked first either way.
_LOGIN_USER = text(
    "SELECT u.id, u.password_hash, u.email_verified_at, u.disabled_at, "
    "EXISTS (SELECT 1 FROM m01_identity.two_factor f "
    "        WHERE f.user_id = u.id AND f.enrolled_at IS NOT NULL) AS two_factor, "
    "(SELECT t.pending_password_hash FROM m01_identity.email_tokens t "
    "  WHERE t.user_id = u.id AND t.purpose = 'verify_email' AND t.used_at IS NULL "
    "    AND t.expires_at > now() "
    "  ORDER BY t.expires_at DESC, t.id DESC LIMIT 1) AS pending_hash "
    "FROM m01_identity.users u WHERE lower(u.email) = lower(:email)"
)
# ``confirmInvitationCode``: an unverified, live user's newest live ``verify_email`` tokens that
# carry an invitation, at most ``CODE_TOKEN_SCAN`` of them. Not just the newest token, as login
# reads: on an install with open sign-up anybody who knows the address can sign up again after the
# invitee, with a password of their own and no invitation, and a newest-only read would then make
# the invitee's real password and code fail for as long as that is repeated. A sign-up without an
# invitation carries no hash and is not read at all.
CODE_TOKEN_SCAN = 5
_CODE_TOKENS = text(
    "SELECT u.id, t.id AS token_id, t.pending_password_hash, t.invitation_token_hash "
    "FROM m01_identity.users u "
    "JOIN m01_identity.email_tokens t ON t.user_id = u.id "
    "WHERE lower(u.email) = lower(:email) AND u.email_verified_at IS NULL "
    "AND u.disabled_at IS NULL AND t.purpose = 'verify_email' AND t.used_at IS NULL "
    "AND t.expires_at > now() AND t.invitation_token_hash IS NOT NULL "
    "ORDER BY t.expires_at DESC, t.id DESC LIMIT :n"
)
_TAKE_CODE_GUESS = text("SELECT oaf.take_invitation_code_guess(:user, :hash)")
_USER_BY_ID = text(
    "SELECT u.id, u.email_verified_at, u.disabled_at, "
    "EXISTS (SELECT 1 FROM m01_identity.two_factor f "
    "        WHERE f.user_id = u.id AND f.enrolled_at IS NOT NULL) AS two_factor "
    "FROM m01_identity.users u WHERE u.id = :user"
)
_NEWEST_FAMILY_TENANT = text(
    "SELECT last_tenant_id FROM m01_identity.refresh_tokens "
    "WHERE user_id = :user AND NOT revoked AND last_tenant_id IS NOT NULL "
    "ORDER BY issued_at DESC, id DESC LIMIT 1"
)
# M01 section 3, ``completeLogin``: one statement, the 60-second window from handoff_issued_at.
_USE_HANDOFF = text(
    "UPDATE m01_identity.login_attempts SET handoff_used_at = now() "
    "WHERE handoff_code_hash = :hash AND handoff_used_at IS NULL "
    "AND handoff_issued_at > now() - interval '60 seconds' "
    "RETURNING user_id, verifier_hash, provider"
)
_NEW_ATTEMPT = text(
    "INSERT INTO m01_identity.second_factor_attempts (user_id, attempt_hash, auth_method) "
    "VALUES (:user, :hash, :method)"
)
# One predicate for "this attempt can still be completed", read twice: once to find whose seed to
# open, and again under the row lock in the transaction that consumes it. A consumed, expired or
# unknown attempt, or one whose user has been disabled since, matches nothing.
_LIVE_ATTEMPT = (
    "SELECT a.id, a.user_id, a.auth_method FROM m01_identity.second_factor_attempts a "
    "JOIN m01_identity.users u ON u.id = a.user_id "
    "WHERE a.attempt_hash = :hash AND a.consumed_at IS NULL AND a.expires_at > now() "
    "AND u.disabled_at IS NULL"
)
_ATTEMPT = text(_LIVE_ATTEMPT)
_ATTEMPT_LOCKED = text(_LIVE_ATTEMPT + " FOR UPDATE OF a")
_CONSUME_ATTEMPT = text(
    "UPDATE m01_identity.second_factor_attempts SET consumed_at = now() WHERE id = :id"
)
# A wrong code counts on the attempt, and the fifth burns it: consumed, so it answers as an unknown
# attempt from then on (coordinator ruling on oaf-api#265). Under the attempt's row lock.
_COUNT_ATTEMPT_FAILURE = text(
    "UPDATE m01_identity.second_factor_attempts SET failed_codes = failed_codes + 1, "
    "consumed_at = CASE WHEN failed_codes + 1 >= :limit THEN now() ELSE consumed_at END "
    "WHERE id = :id"
)
# Minting an attempt first removes the same user's dead ones -- consumed or expired -- so the table
# holds at most the live attempts plus one login's worth. Never a live attempt, never another
# user's.
_SWEEP_ATTEMPTS = text(
    "DELETE FROM m01_identity.second_factor_attempts "
    "WHERE user_id = :user AND (consumed_at IS NOT NULL OR expires_at <= now())"
)
# A password reset closes every pending second step of the user: an attempt minted with the old
# password must not complete after the password has changed.
_CLOSE_ATTEMPTS = text(
    "UPDATE m01_identity.second_factor_attempts SET consumed_at = now() "
    "WHERE user_id = :user AND consumed_at IS NULL"
)
# ``changePassword``: the live session a bearer is, and that user's password and factor.
_SESSION_OF = text("SELECT user_id, refresh_family_id, tenant_id FROM oaf.session_of(:hash)")
_PASSWORD_OF = text(
    "SELECT u.password_hash, u.disabled_at, "
    "EXISTS (SELECT 1 FROM m01_identity.two_factor f "
    "        WHERE f.user_id = u.id AND f.enrolled_at IS NOT NULL) AS two_factor "
    "FROM m01_identity.users u WHERE u.id = :user"
)
_COUNT_FAILED_LOGIN = text(
    "INSERT INTO m01_identity.auth_counters (name, window_start, value) "
    "VALUES ('failed_logins', date_trunc('minute', now()), 1) "
    "ON CONFLICT (name, window_start) DO UPDATE SET value = m01_identity.auth_counters.value + 1"
)


def _password(value: SecretStr) -> str:
    """The password, checked for length in code points and never trimmed."""
    raw = value.get_secret_value()
    if len(raw) > PASSWORD_MAX:
        raise _err("request.validation")
    if len(raw) < PASSWORD_MIN:
        raise _err("auth.weak_password")
    return raw


def _email(value: str) -> str:
    """Trimmed; kept as entered for display, compared as ``lower()`` in SQL (ruling 7)."""
    email = value.strip()
    local, at, domain = email.rpartition("@")
    if not at or not local or not domain or len(email) > EMAIL_MAX:
        raise _err("request.validation")
    return email


def _domain(email: str) -> str:
    """The part after the **last** ``@``, case-folded, for the sign-up domain rule."""
    return email.rpartition("@")[2].lower()


def _providers(raw: Any) -> list[str]:
    """The configured sign-in providers' names, in a stable order."""
    known = ("google", "microsoft", "oidc")
    if isinstance(raw, dict):
        names = {str(k) for k, v in raw.items() if v}
    elif isinstance(raw, list):
        names = {str(e.get("provider")) for e in raw if isinstance(e, dict)}
    else:
        names = set()
    return [p for p in known if p in names]


class AccountService:
    """The account half of ``oaf-auth``: everything before a session exists."""

    def __init__(
        self,
        engine: AsyncEngine,
        sessions: SessionService,
        tenancy: PersonalTenancy,
        signup_keys: SignupKeys | None,
        audit: AuditLog,
        email: Email,
        origins: RecordedOrigins,
        *,
        hasher: PasswordHasher | None = None,
        clock: Callable[[], datetime] | None = None,
        second_factor: FactorCheck | None = None,
    ) -> None:
        self._engine = engine
        self._sessions = sessions
        self._tenancy = tenancy
        self._signup_keys = signup_keys
        self._audit = audit
        self._email = email
        self._origins = origins
        self._hasher = hasher or PasswordHasher()
        self._clock = clock or (lambda: datetime.now(UTC))
        # The seed check ``completeSecondFactor`` needs; without it (a process with no route to
        # M3) that operation answers platform.unavailable rather than admitting any code.
        self._second_factor = second_factor
        # Made at start-up by the same hasher, so verifying against it costs what a real
        # verification costs. Its plaintext is thrown away: nothing can ever match it.
        self._dummy = self._hasher.hash(secrets.token_urlsafe(32))

    # --- hashing, off the event loop ------------------------------------------------------------

    async def _hash(self, password: str) -> str:
        return await asyncio.to_thread(self._hasher.hash, password)

    async def _verify(self, stored: str | None, password: str) -> bool:
        """Exactly one argon2 verification, against ``stored`` or the dummy hash."""
        target = stored or self._dummy

        def run() -> bool:
            try:
                return self._hasher.verify(target, password)
            except (VerifyMismatchError, VerificationError, InvalidHashError):
                return False

        matched = await asyncio.to_thread(run)
        return matched and stored is not None

    async def _link(self, template: str, token: str) -> str:
        """``<first recorded UI origin>/auth/...#token=<t>``: the token in the fragment only."""
        return await ui_link(self._origins, template, token)

    # --- sign-in options ------------------------------------------------------------------------

    async def sign_in_options(self) -> SignInOptions:
        async with no_tenant_transaction(self._engine) as conn:
            row = (await conn.execute(_SETTINGS)).one()
        mode: Literal["invite_only", "open"] = (
            "open" if row.signup_mode == "open" else "invite_only"
        )
        return SignInOptions(methods=["password", *_providers(row.sign_in_providers)], sign_up=mode)

    # --- sign-up --------------------------------------------------------------------------------

    async def sign_up(
        self,
        email: str,
        password: SecretStr,
        name: str,
        language: str,
        invitation_token: SecretStr | None = None,
    ) -> Literal["sent", "not_configured"]:
        """``signUp`` in one call: ``check_sign_up`` then ``complete_sign_up``. The route runs the
        second half after its response instead; tests and in-process callers use this."""
        accepted = await self.check_sign_up(email, password, name, language, invitation_token)
        await self.complete_sign_up(accepted)
        return accepted.verification

    async def check_sign_up(
        self,
        email: str,
        password: SecretStr,
        name: str,
        language: str,
        invitation_token: SecretStr | None = None,
    ) -> "AcceptedSignUp":
        """Everything ``signUp`` answers from, and **nothing that reads the address's account**.

        The request's own shape, the installation's policy, the invitation it carries (A137) and
        whether mail is configured: none depends on whether the address has an account, so the
        202 cannot either. The account read, the token write, the hash and the mail are
        ``complete_sign_up``'s, which the route runs after the response, as reset does (review
        finding: the verified path skipped the insert and the mail call, and answered faster).
        """
        address = _email(email)
        _password(password)
        display = name.strip()
        if not display or len(display) > NAME_MAX or language not in LANGUAGES:
            raise _err("request.validation")
        invitation_hash: str | None = None
        if invitation_token is not None:
            value = invitation_token.get_secret_value()
            if not value or len(value) > TOKEN_MAX:
                raise _err("auth.invitation_invalid")
            invitation_hash = bearer_hash(value)
        async with no_tenant_transaction(self._engine) as conn:
            if invitation_hash is not None:
                # An invitation bypasses the policy and the domain list (M01 section 3), and A137
                # is what proves it is one.
                try:
                    await conn.execute(
                        _CHECK_INVITATION, {"hash": invitation_hash, "email": address}
                    )
                except DBAPIError as exc:
                    code = _INVITATION_CODES.get(_sqlstate(exc) or "")
                    if code is None:
                        raise
                    raise _err(code) from None
            else:
                settings = (await conn.execute(_SETTINGS)).one()
                if settings.signup_mode != "open":
                    raise _err("auth.signup_closed")
                domains = {d.lower() for d in settings.signup_email_domains or ()}
                if domains and _domain(address) not in domains:
                    raise _err("auth.signup_domain_not_allowed")
        configured = await self._email.email_delivery_configured()
        return AcceptedSignUp(
            address=address,
            password=password,
            name=display,
            language=language,
            invitation_hash=invitation_hash,
            verification="sent" if configured else "not_configured",
        )

    async def complete_sign_up(self, accepted: "AcceptedSignUp") -> None:
        """The account-dependent half of ``signUp``, run after the response.

        A verified or disabled address creates nothing and is sent nothing; a new or unverified one
        gets one more ``verify_email`` token with its own pending values (pre-hijack), and its mail
        when delivery is configured. Never a change to an existing user.
        """
        pending = await self._hash(accepted.password.get_secret_value())
        token = secrets.token_urlsafe(32)
        token_id: uuid.UUID | None = None
        async with no_tenant_transaction(self._engine) as conn:
            await conn.execute(_LOCK_EMAIL, {"email": accepted.address})
            user = (await conn.execute(_USER_BY_EMAIL, {"email": accepted.address})).first()
            if user is None:
                user_uuid = (
                    await conn.execute(
                        _NEW_USER,
                        {
                            "email": accepted.address,
                            "name": accepted.name,
                            "language": accepted.language,
                        },
                    )
                ).scalar_one()
            elif user.email_verified_at is None and user.disabled_at is None:
                user_uuid = user.id
            else:
                return  # verified or disabled: nothing is created and nothing is sent
            await conn.execute(
                _PASSWORD_METHOD, {"user": user_uuid, "subject": from_uuid(user_uuid, "usr")}
            )
            token_id = (
                await conn.execute(
                    _NEW_VERIFY_TOKEN,
                    {
                        "hash": _sha256(token),
                        "user": user_uuid,
                        "invitation": accepted.invitation_hash,
                        "password": pending,
                        "name": accepted.name,
                        "language": accepted.language,
                    },
                )
            ).scalar_one()
        if accepted.verification != "sent":
            return  # never a link: the requester is the unverified party (open question 9)
        link = await self._link(VERIFY_LINK, token)
        with idempotency_key(f"mail:{token_id}"):
            await self._email.send_untenanted_email(
                "verify_email",
                accepted.address,
                "es" if accepted.language == "es" else "en",
                {"link": link},
            )

    # --- email verification ---------------------------------------------------------------------

    async def _burn(
        self, conn: AsyncConnection, token: SecretStr, purpose: str
    ) -> tuple[Any | None, str]:
        """The single-use burn, and the refusal to raise once the transaction has closed."""
        value = token.get_secret_value()
        if not value or len(value) > TOKEN_MAX:
            return None, "auth.token_invalid"
        digest = _sha256(value)
        row = (await conn.execute(_BURN, {"hash": digest, "purpose": purpose})).first()
        if row is not None:
            return row, ""
        expired = (await conn.execute(_WHY_NOT, {"hash": digest, "purpose": purpose})).scalar()
        return None, "auth.token_expired" if expired else "auth.token_invalid"

    async def confirm_email_verification(self, token: SecretStr) -> Verification:
        """``confirmEmailVerification``: apply the clicked token's values, verify, join or create.

        Invited: A138 in a savepoint, so a refusal still commits the verification and answers
        ``workspace: null`` with ``invitation_error``. Otherwise the personal tenant, in this same
        transaction (M2 joins it), and M3's key after the commit (T11).
        """
        async with no_tenant_transaction(self._engine) as conn:
            row, refusal = await self._burn(conn, token, "verify_email")
            if row is not None:
                verified = await self._apply_verification(conn, row)
        if row is None:
            raise _err(refusal)
        return await self._verification(verified)

    async def _apply_verification(self, conn: AsyncConnection, row: Any) -> _Verified:
        """Everything a burned ``verify_email`` token does, on the burn's own transaction.

        The token's pending values become the user's and the email is verified; every other live
        verify link of the user is burned. Then either A138 accepts the invitation the token
        carries, or the personal tenant is created. Shared by the link and the invitation code, so
        the two cannot drift apart.
        """
        out = _Verified()
        user = row.user_id
        await conn.execute(
            _APPLY_PENDING,
            {
                "user": user,
                "password": row.pending_password_hash,
                "name": row.pending_name,
                "language": row.pending_language,
            },
        )
        await conn.execute(_BURN_OTHER_VERIFY, {"user": user})
        if row.invitation_token_hash is not None:
            out.invited = True
            # A savepoint, so A138's refusal undoes A138 alone and the verification above still
            # commits (M01 section 3). Plain SQL: the kernel owns transaction starts.
            await conn.execute(_SAVEPOINT)
            try:
                await conn.execute(
                    _ACCEPT_AT_SIGNUP, {"user": user, "hash": row.invitation_token_hash}
                )
            except DBAPIError as exc:
                code = _INVITATION_CODES.get(_sqlstate(exc) or "")
                if code is None:
                    raise
                await conn.execute(_ROLLBACK_TO_SAVEPOINT)
                out.invitation_error = code
            else:
                await conn.execute(_RELEASE_SAVEPOINT)
            return out
        name = (row.pending_name or "").strip()[:NAME_MAX]
        language = row.pending_language or "en"
        async with self._tenancy.joined(conn):
            created = await self._tenancy.create_personal_tenant(
                name, language, from_uuid(user, "usr")
            )
        out.lifecycle = str(created.lifecycle_id)
        tenant = uuid.UUID(hex=str(created.id).partition("_")[2])
        for m in (await conn.execute(_LOGIN_MEMBERSHIPS, {"user": user})).all():
            if m.tenant_id == tenant:
                out.workspace_membership = from_uuid(m.membership_id, "mbr")
        return out

    async def _verification(self, verified: _Verified) -> Verification:
        """The answer, after the commit: M3's key call runs only once the tenant is durable."""
        if verified.invited:
            return Verification(workspace=None, invitation_error=verified.invitation_error)
        assert verified.lifecycle is not None and verified.workspace_membership is not None
        return Verification(
            workspace=Workspace(
                membership_id=verified.workspace_membership,
                state=await self._signup_key(verified.lifecycle),
            )
        )

    # --- the invitation code ---------------------------------------------------------------------

    async def confirm_invitation_code(
        self, email: str, password: SecretStr, code: str
    ) -> Verification:
        """``confirmInvitationCode``: the invitation code does what the verification link does.

        For an invitation made with a code: every one on an install with no email delivery, where
        no verification link can ever arrive (oaf-ui#28), and the installation operator's on any
        install. An invitation without a code is refused like a wrong one. The password is checked
        against the pending hash of the user's live ``verify_email`` tokens that carry an
        invitation, the newest ``CODE_TOKEN_SCAN`` of them. The code is checked against the
        invitation of every token whose password matches, and the token whose invitation's code
        matches is the one burned and applied exactly as a click on its link would
        (``_apply_verification``). So the answer is ``confirmEmailVerification``'s: ``workspace``
        null, with ``invitation_error`` when A138 refused. Another sign-up for the same address
        after the invited one, with another password and no invitation, neither hides the invitee's
        token nor lends its own password to the code.

        **One refusal**, ``auth.invitation_code_invalid``, for an unknown or verified address, a
        wrong password, a wrong or exhausted code, an expired, revoked or accepted invitation and
        an invitation made without a code, so the answer says neither which part was wrong nor
        whether the account exists. **The same number of argon2 verifications on every path** but
        the last: ``CODE_TOKEN_SCAN`` for the password, one per scanned token and the dummy for
        each empty slot, then ``CODE_TOKEN_SCAN`` for the code, against each candidate
        invitation's code hash and the dummy for the rest, so an unknown address costs what a
        wrong code does. Every token whose password matches is a candidate, so a person invited
        twice who signed up from both with one password can use either code.

        **Five guesses per invitation.** A guess is taken by ``oaf.take_invitation_code_guess``
        only once the password has matched, so somebody who knows the address alone cannot use up
        the invitee's code; it is counted before the code is checked, under the invitation's row
        lock, so concurrent guesses cannot exceed five. One is taken on every candidate
        invitation, so a wrong code counts on each of them (and a right one also counts one on
        the others). After five the definer answers nothing and the admin invites again.
        """
        raw = password.get_secret_value()
        if len(raw) > PASSWORD_MAX:
            raise _err("request.validation")
        address = email.strip()
        canonical = invitation_code.normalise(code)
        candidates: list[Any] = []
        if address and len(address) <= EMAIL_MAX:
            async with no_tenant_transaction(self._engine) as conn:
                candidates = list(
                    (
                        await conn.execute(_CODE_TOKENS, {"email": address, "n": CODE_TOKEN_SCAN})
                    ).all()
                )
        # Every scanned token whose pending password matches is a candidate, not only the first:
        # somebody invited twice who signed up from both with one password must be able to use
        # either code. Always CODE_TOKEN_SCAN password checks, the dummy for each empty slot.
        matched: dict[str, Any] = {}  # invitation token hash -> its newest matching token
        for i in range(CODE_TOKEN_SCAN):
            candidate = candidates[i] if i < len(candidates) else None
            stored = None if candidate is None else candidate.pending_password_hash
            if await self._verify(stored, raw) and candidate is not None:
                matched.setdefault(candidate.invitation_token_hash, candidate)
        # One guess taken on each candidate invitation, before any code is checked, so a wrong code
        # counts on all of them and concurrent tries cannot exceed five on any.
        guessed: list[tuple[Any, str]] = []
        if matched and canonical is not None:
            async with no_tenant_transaction(self._engine) as conn:
                for invitation, candidate in matched.items():
                    found = (
                        await conn.execute(
                            _TAKE_CODE_GUESS, {"user": candidate.id, "hash": invitation}
                        )
                    ).scalar()
                    if found is not None:
                        guessed.append((candidate, found))
        # Always CODE_TOKEN_SCAN code checks too, the dummy for each empty slot, and the first
        # invitation whose code matches is the one used.
        token: Any | None = None
        for i in range(CODE_TOKEN_SCAN):
            candidate, code_hash = guessed[i] if i < len(guessed) else (None, None)
            if await self._verify(code_hash, canonical or "") and token is None:
                token = candidate
        if token is None:
            await self._failed_login("invitation_code", "auth.invitation_code_invalid")
            raise _err("auth.invitation_code_invalid")
        assert token is not None
        async with no_tenant_transaction(self._engine) as conn:
            row = (
                await conn.execute(_BURN_BY_ID, {"id": token.token_id, "purpose": "verify_email"})
            ).first()
            if row is not None:
                verified = await self._apply_verification(conn, row)
        if row is None:
            # Burned or expired since it was read: a racing confirmation got there first.
            await self._failed_login("invitation_code", "auth.invitation_code_invalid")
            raise _err("auth.invitation_code_invalid")
        return await self._verification(verified)

    async def _signup_key(self, lifecycle_id: str) -> Literal["setting_up", "active"]:
        """M3's fast path after the commit (T11). Any failure leaves the durable job to finish."""
        if self._signup_keys is None:
            return "setting_up"
        try:
            with idempotency_key(f"signup-key:{lifecycle_id}"):
                outcome = await self._signup_keys.create_tenant_key_for_signup(lifecycle_id)
        except Exception as exc:  # the key worker retries; the sign-up has already committed
            logger.warning(
                "sign-up key call failed; the key job will retry: %s", type(exc).__name__
            )
            return "setting_up"
        return "active" if outcome in {"created", "already_created"} else "setting_up"

    # --- password login -------------------------------------------------------------------------

    async def _tenant_for(self, conn: AsyncConnection, user: uuid.UUID) -> uuid.UUID:
        """A136's tenant choice: the newest family's tenant if still active, else the lowest
        ``active`` membership, else the lowest ``setting_up`` one."""
        rows = (await conn.execute(_LOGIN_MEMBERSHIPS, {"user": user})).all()
        newest = (await conn.execute(_NEWEST_FAMILY_TENANT, {"user": user})).scalar()
        if newest is not None and any(r.tenant_id == newest and r.state == "active" for r in rows):
            return uuid.UUID(str(newest))
        for state in ("active", "setting_up"):
            for r in rows:  # ordered by membership id in the definer
                if r.state == state:
                    return uuid.UUID(str(r.tenant_id))
        raise _err("auth.membership_not_found")

    async def _failed_login(self, method: str, reason: str) -> None:
        """Counted per minute on the database clock, and written to the installation stream with
        the method and the reason key only -- never the email or the password."""
        async with no_tenant_transaction(self._engine) as conn:
            await conn.execute(_COUNT_FAILED_LOGIN)
        try:
            await self._audit.record_installation_audit(
                None,
                AuditEntry(
                    scope="installation",
                    tenant_id=None,
                    actor=SYSTEM_ACTOR,
                    source="system",
                    action="login_failed",
                    target_kind="login",
                    target_id=method,
                    before=None,
                    after={"method": method, "reason": reason},
                    at=self._clock(),
                    request_id=new_id("req"),
                ),
            )
        except Exception as exc:
            logger.error("failed-login audit not written: %s", type(exc).__name__)
            raise _err("platform.unavailable") from None

    async def _start(
        self,
        user: uuid.UUID,
        method: str,
        *,
        tenant: uuid.UUID | None = None,
        second_factor: str | None = None,
    ) -> MintedSession:
        """Choose the tenant, mint, and audit the login under the new session.

        If the audit write fails, the new session and its family are revoked before answering 503,
        so no live session leaves without its record (M01 section 3; amendment 25). Exactly that
        family: the user's other sessions are not this login's to take back, and revoking them
        would let anything that breaks the audit write sign a user out everywhere. If the
        revocation itself fails the answer is still 503 and neither token leaves this process, so
        the family stays live in the table with no holder; the error log records it.
        """
        if tenant is None:
            async with no_tenant_transaction(self._engine) as conn:
                tenant = await self._tenant_for(conn, user)
        # ``tenant`` is named only by the test harness's ``login(email, tenant)``; every route
        # passes none. oaf.mint_session refuses a tenant the user is not a member of either way.
        minted = await self._sessions.start(
            user, tenant, auth_method=method, second_factor_method=second_factor
        )
        ctx = TenantContext(
            tenant_id=from_uuid(tenant, "ten"),
            actor=Actor(kind="user", id=from_uuid(user, "usr")),
            credential="session",
            credential_hash=SecretStr(bearer_hash(minted.access_token.get_secret_value())),
            source="ui",
            request_id=new_id("req"),
        )
        try:
            await self._audit.record_audit(
                ctx,
                AuditEntry(
                    tenant_id=ctx.tenant_id,
                    actor=ctx.actor,
                    source=ctx.source,
                    action="login",
                    target_kind="login",
                    target_id=method,
                    before=None,
                    after={"method": method},
                    at=self._clock(),
                    request_id=ctx.request_id,
                ),
            )
        except Exception as exc:
            logger.error(
                "login audit not written; revoking the new session: %s", type(exc).__name__
            )
            try:
                await self._sessions.revoke_family_now(minted.family_id)
            except Exception as revoke_exc:
                logger.error(
                    "login audit not written and the new session not revoked: %s",
                    type(revoke_exc).__name__,
                )
            raise _err("platform.unavailable") from None
        return minted

    async def _start_or_challenge(
        self, user: uuid.UUID, method: str, *, enrolled: bool
    ) -> MintedSession | SecondFactorChallenge:
        """The session, or the second step for an enrolled user.

        ``enrolled`` is what the login read. A user who enrolled since is caught by
        ``SessionService.start`` and gets the same step."""
        if not enrolled:
            try:
                return await self._start(user, method)
            except SecondFactorDue:
                pass
        return await self._challenge(user, method)

    async def _challenge(self, user: uuid.UUID, method: str) -> SecondFactorChallenge:
        """The pending second step: a fresh attempt id, of which only the sha256 is kept."""
        token = secrets.token_urlsafe(32)
        async with no_tenant_transaction(self._engine) as conn:
            await conn.execute(_SWEEP_ATTEMPTS, {"user": user})
            await conn.execute(
                _NEW_ATTEMPT, {"user": user, "hash": _sha256(token), "method": method}
            )
        return SecondFactorChallenge(attempt_id=SecretStr(token))

    async def login_with_password(
        self, email: str, password: SecretStr
    ) -> MintedSession | SecondFactorChallenge:
        raw = password.get_secret_value()
        if len(raw) > PASSWORD_MAX:
            raise _err("request.validation")
        address = email.strip()
        async with no_tenant_transaction(self._engine) as conn:
            user = (
                (await conn.execute(_LOGIN_USER, {"email": address})).first()
                if address and len(address) <= EMAIL_MAX
                else None
            )
        stored: str | None = None
        if user is not None:
            stored = user.password_hash
            if stored is None and user.email_verified_at is None:
                stored = user.pending_hash
        matched = await self._verify(stored, raw)
        if user is None or not matched or user.disabled_at is not None:
            await self._failed_login("password", "auth.invalid_credentials")
            raise _err("auth.invalid_credentials")
        if user.email_verified_at is None:
            raise _err("auth.email_not_verified")
        # Reached only after the password verified and the address is verified, so an attempt id is
        # never evidence about an account to someone without its password.
        return await self._start_or_challenge(user.id, "password", enrolled=user.two_factor)

    # --- the redirect handoff -------------------------------------------------------------------

    async def complete_login(
        self, code: SecretStr, verifier: SecretStr
    ) -> MintedSession | SecondFactorChallenge:
        """``completeLogin``: the code is burned by the one statement, whatever follows."""
        value = code.get_secret_value()
        if not value or len(value) > TOKEN_MAX:
            raise _err("auth.handoff_invalid")
        async with no_tenant_transaction(self._engine) as conn:
            attempt = (await conn.execute(_USE_HANDOFF, {"hash": _sha256(value)})).first()
        if attempt is None:
            raise _err("auth.handoff_invalid")
        presented = verifier.get_secret_value()
        digest = _sha256(presented) if len(presented) <= TOKEN_MAX else ""
        if not presented or not hmac.compare_digest(digest, attempt.verifier_hash):
            raise _err("auth.verifier_mismatch")
        if attempt.user_id is None:
            raise _err("auth.handoff_invalid")
        async with no_tenant_transaction(self._engine) as conn:
            user = (await conn.execute(_USER_BY_ID, {"user": attempt.user_id})).first()
        if user is None or user.disabled_at is not None:
            raise _err("auth.handoff_invalid")
        if user.email_verified_at is None:
            raise _err("auth.email_not_verified")
        return await self._start_or_challenge(user.id, attempt.provider, enrolled=user.two_factor)

    # --- the second factor ----------------------------------------------------------------------

    async def complete_second_factor(self, attempt_id: SecretStr, code: str) -> MintedSession:
        """``completeSecondFactor``: a good code for the attempt's user mints the session.

        A wrong code is ``auth.second_factor_invalid`` and leaves the attempt usable, so a mistyped
        code is a retry rather than a new password login; the code's step is spent only by a code
        that succeeds. The attempt is consumed in the transaction that spends the step, and the
        session is minted after it commits with the factor recorded on the new family, so
        ``require_operator`` passes straight after an operator's login.

        Every refused code counts twice, under the attempt's row lock: on the attempt, whose fifth
        wrong code burns it, and on the user (``FactorCheck.spend``), whose fifth inside 15 minutes
        refuses every code for 15 minutes. A refused user's code counts on the attempt too, so the
        attempt burns on the same schedule either way and nothing in the answers tells the two
        apart.
        """
        value = attempt_id.get_secret_value()
        if not value or len(value) > TOKEN_MAX:
            raise _err("auth.token_expired")
        digest = _sha256(value)
        async with no_tenant_transaction(self._engine) as conn:
            attempt = (await conn.execute(_ATTEMPT, {"hash": digest})).first()
        if attempt is None:
            raise _err("auth.token_expired")
        if self._second_factor is None:
            raise _err("platform.unavailable")
        opened = await self._second_factor.seed_of(attempt.user_id, enrolled=True)
        verdict: Verdict = "absent"
        async with no_tenant_transaction(self._engine) as conn:
            held = (await conn.execute(_ATTEMPT_LOCKED, {"hash": digest})).first()
            if held is not None:
                verdict = await self._second_factor.spend(
                    conn, held.user_id, opened, code, enrolled=True
                )
                if verdict == "admitted":
                    await conn.execute(_CONSUME_ATTEMPT, {"id": held.id})
                else:
                    await conn.execute(
                        _COUNT_ATTEMPT_FAILURE,
                        {"id": held.id, "limit": SECOND_FACTOR_FAILURE_LIMIT},
                    )
        if held is None:
            raise _err("auth.token_expired")  # consumed by a racing request meanwhile
        if verdict != "admitted":
            raise await self._second_factor.failed(held.user_id, "completeSecondFactor", verdict)
        return await self._start(held.user_id, held.auth_method, second_factor=SECOND_FACTOR_METHOD)

    # --- password reset -------------------------------------------------------------------------

    async def request_password_reset(self, email: str) -> None:
        """The work behind ``requestPasswordReset``'s 202, run after the response.

        Delivery off: nothing is written and nothing is sent. Otherwise any existing, non-disabled
        account gets a fresh token, verified or not, and is not verified by it.
        """
        address = email.strip()
        if not address or len(address) > EMAIL_MAX:
            return
        if not await self._email.email_delivery_configured():
            return
        token = secrets.token_urlsafe(32)
        async with no_tenant_transaction(self._engine) as conn:
            user = (await conn.execute(_USER_BY_EMAIL, {"email": address})).first()
            if user is None or user.disabled_at is not None:
                return
            await conn.execute(_DROP_UNUSED_RESETS, {"user": user.id})
            token_id = (
                await conn.execute(_NEW_RESET_TOKEN, {"hash": _sha256(token), "user": user.id})
            ).scalar_one()
        link = await self._link(RESET_LINK, token)
        with idempotency_key(f"mail:{token_id}"):
            await self._email.send_untenanted_email(
                "password_reset",
                user.email,
                "es" if user.language == "es" else "en",
                {"link": link},
            )

    async def confirm_password_reset(self, token: SecretStr, password: SecretStr) -> None:
        """``confirmPasswordReset``: the new password and the revocation of every session of the
        user commit together. An admin-minted token is refused, and spent, if its target has since
        joined another tenant, left the minting one, become the operator or enrolled a second
        factor (oaf-api#267); a self-service token is not rechecked."""
        raw = _password(password)
        new_hash = await self._hash(raw)
        minted_for = admin_reset_membership(token.get_secret_value())
        async with no_tenant_transaction(self._engine) as conn:
            row, refusal = await self._burn(conn, token, "password_reset")
            if row is not None and minted_for is not None:
                # An admin-minted link (oaf-api#267): the definer's refusals held at mint and are
                # read again now. A refusal answers as an unknown token does -- the holder may be
                # the admin, and "this account joined another tenant" is not theirs to learn -- and
                # the burn commits, so the link is spent rather than waiting for the state to
                # change back.
                allowed = (
                    await conn.execute(
                        _RESET_LINK_STILL_ALLOWED, {"user": row.user_id, "m": minted_for}
                    )
                ).scalar_one()
                if not allowed:
                    row, refusal = None, "auth.token_invalid"
            if row is not None:
                await conn.execute(_SET_PASSWORD, {"user": row.user_id, "password": new_hash})
                await conn.execute(
                    _PASSWORD_METHOD,
                    {"user": row.user_id, "subject": from_uuid(row.user_id, "usr")},
                )
                await conn.execute(_BURN_OTHER_RESETS, {"user": row.user_id})
                # A verify link still in the inbox must not later replace the password just set.
                await conn.execute(_BURN_OTHER_VERIFY, {"user": row.user_id})
                # Nor may a second step started with the old password finish now.
                await conn.execute(_CLOSE_ATTEMPTS, {"user": row.user_id})
                await self._sessions.revoke_user(conn, row.user_id)
        if row is None:
            raise _err(refusal)

    # --- password change ------------------------------------------------------------------------

    async def change_password(
        self,
        access_token: SecretStr,
        current: SecretStr,
        new: SecretStr,
        code: str | None = None,
    ) -> None:
        """``changePassword``: the signed-in user sets a new password with the current one.

        A user with an enrolled second factor also gives a current code. The new password, the
        burning of every pending reset and verify link, the closing of second steps started with the
        old password, the revocation of every **other** sign-in of the user and the audit entry
        commit together; the sign-in that made the change stays. A wrong current password is
        ``auth.current_password_invalid`` (400, never 401: the caller is signed in) and is audited
        as a failed login, as a wrong password at sign-in is.
        """
        value = access_token.get_secret_value()
        if not value or len(value) > TOKEN_MAX:
            raise _err("auth.unauthenticated")
        digest = bearer_hash(value)
        raw_current = current.get_secret_value()
        if len(raw_current) > PASSWORD_MAX:
            raise _err("request.validation")
        raw_new = _password(new)
        async with no_tenant_transaction(self._engine) as conn:
            caller = (await conn.execute(_SESSION_OF, {"hash": digest})).first()
            user = (
                (await conn.execute(_PASSWORD_OF, {"user": caller.user_id})).first()
                if caller is not None
                else None
            )
        if caller is None or user is None or user.disabled_at is not None:
            raise _err("auth.unauthenticated")
        if not await self._verify(user.password_hash, raw_current):
            await self._failed_login("password", "auth.current_password_invalid")
            raise _err("auth.current_password_invalid")
        factor = self._second_factor
        opened = None
        if user.two_factor:
            if factor is None:
                raise _err("platform.unavailable")
            if not code:
                raise _err("auth.second_factor_invalid")
            opened = await factor.seed_of(caller.user_id, enrolled=True)
        new_hash = await self._hash(raw_new)
        user_ref = from_uuid(caller.user_id, "usr")
        ctx = TenantContext(
            tenant_id=from_uuid(caller.tenant_id, "ten"),
            actor=Actor(kind="user", id=user_ref),
            credential="session",
            credential_hash=SecretStr(digest),
            source="ui",
            request_id=new_id("req"),
        )
        verdict: Verdict = "admitted"
        async with no_tenant_transaction(self._engine) as conn:
            # Before ``spend`` locks the factor row: the order ``confirmTwoFactorEnrollment`` and
            # ``stepUp`` take them in.
            await self._sessions.lock_user(conn, caller.user_id)
            still = (await conn.execute(_SESSION_OF, {"hash": digest})).first()
            if still is None or still.user_id != caller.user_id:
                raise _err("auth.unauthenticated")  # signed out meanwhile
            if user.two_factor and factor is not None:
                verdict = await factor.spend(
                    conn, caller.user_id, opened, code or "", enrolled=True
                )
            if verdict == "admitted":
                await conn.execute(_SET_PASSWORD, {"user": caller.user_id, "password": new_hash})
                await conn.execute(_PASSWORD_METHOD, {"user": caller.user_id, "subject": user_ref})
                await conn.execute(_BURN_OTHER_RESETS, {"user": caller.user_id})
                await conn.execute(_BURN_OTHER_VERIFY, {"user": caller.user_id})
                await conn.execute(_CLOSE_ATTEMPTS, {"user": caller.user_id})
                if caller.refresh_family_id is None:
                    await self._sessions.revoke_user(conn, caller.user_id)
                else:
                    await self._sessions.revoke_user_except(
                        conn, caller.user_id, caller.refresh_family_id
                    )
                try:
                    await self._audit.record_audit(
                        ctx,
                        AuditEntry(
                            tenant_id=ctx.tenant_id,
                            actor=ctx.actor,
                            source=ctx.source,
                            action=PASSWORD_CHANGED_ACTION,
                            target_kind="user",
                            target_id=user_ref,
                            before=None,
                            after=None,
                            at=self._clock(),
                            request_id=ctx.request_id,
                        ),
                    )
                except Exception as exc:
                    # Raising here rolls the change back: no new password without its record.
                    logger.error("password change audit not written: %s", type(exc).__name__)
                    raise _err("platform.unavailable") from None
        if verdict != "admitted" and factor is not None:
            raise await factor.failed(caller.user_id, "changePassword", verdict)
