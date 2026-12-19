# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M1's second factor as ``oaf-auth`` serves it: enrolment, removal, step-up and the shared check
(M01 section 3, *The signed-in user* and the ``/v1/auth/*`` rows; oaf-api#228).

Only ``oaf-auth`` runs this, as ``oaf_auth``. The arithmetic and the seal are ``totp``'s; this
module decides **who** is presenting a code and **what** a good code changes.

Who is presenting, without reading a credential (oaf-auth holds no ``SELECT`` on
``oaf.credentials``): the caller hashes the presented bearer and asks ``oaf.session_of``, which
answers one row for a live ``session`` and nothing at all otherwise (coordinator ruling,
2026-11-05). Everything here takes the user, the refresh family and the tenant from that row and
never from the request.

What a good code changes, in **one** transaction that also spends the step:

* ``confirmTwoFactorEnrollment`` sets ``enrolled_at`` and records the factor on the caller's
  refresh family, so ``require_operator`` passes straight after enrolment (M01 section 2,
  *Operator two-factor*);
* ``stepUp`` records the factor on the family, after refusing an access token and a cookie of
  different families (M01 *Amendments (2026-10-31)* point 5);
* ``removeTwoFactor`` deletes the row, refused first for the operator, for an owner of a
  publisher tenant, and for a member of a workspace that requires two-factor (oaf-api#91).

**The seed is opened before the transaction and checked again inside it.** Opening is a call to M3
over the internal listener; holding row locks across a network call would make one slow vault
answer stall every login of that user. So the sealed blob is read, opened, and then the row is
locked and the blob compared: a seed replaced in between (a second enrolment start) refuses the
code rather than admitting it against the old seed.

**Wrong codes are counted** (security review round 1 on oaf-api#265). Every code check --
``completeSecondFactor``, ``stepUp``, ``removeTwoFactor`` and ``confirmTwoFactorEnrollment`` --
goes through :meth:`FactorCheck.spend`, which counts a wrong code on the user's ``two_factor`` row
under the row lock it already holds, so replicas checking codes for one user at once are
serialised by that lock and cannot each read "under the limit". Five wrong codes inside 15
minutes refuse every code of that user for the next 15 minutes, database clock only. A refused
user's code is still opened and checked, and the answer is ``auth.second_factor_invalid`` exactly
as for a wrong code, so neither the answer nor the work done says which it was. Each refusal is
written to the installation audit as ``login_failed``, as the failed password login is, and
counted per minute in ``auth_counters``; neither ever carries the code.
"""

import hashlib
import hmac
import logging
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal

from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import Actor
from oaf_kernel.contracts.m13_observability import AuditLog
from oaf_kernel.db.scope import no_tenant_transaction, scope_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, new_id
from pydantic import SecretBytes, SecretStr
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_api.m01_identity import sealed_seeds, totp
from oaf_api.m01_identity.bearer import bearer_hash
from oaf_api.m01_identity.common import user_id
from oaf_api.m01_identity.sessions import SessionService

logger = logging.getLogger(__name__)

# The method recorded beside ``second_factor_at``. TOTP is the only factor phase 1 has.
METHOD = "totp"
DEFAULT_ISSUER = "OpenAgenticFramework"
CODE_MAX = 16  # a code is six digits; this only bounds what is read
VALUE_MAX = 512  # a bearer value or an enrolment id, bounded before it is hashed
# Five wrong codes inside the window refuse that user's codes for the window (coordinator ruling,
# oaf-api#265). The window is written into the SQL below as a literal interval, so a change here
# must change both.
FAILURE_LIMIT = 5
REFUSAL_WINDOW = "15 minutes"
SYSTEM_ACTOR = Actor(kind="system", id="oaf-auth")

# What one code check came to. ``absent``: the user has no factor row at all, so nothing was
# checked or counted. ``wrong`` and ``refused`` both answer ``auth.second_factor_invalid``; the
# difference is for the audit only.
Verdict = Literal["admitted", "wrong", "refused", "absent"]

_STATUS = {
    "auth.unauthenticated": 401,
    "auth.refresh_invalid": 401,
    "auth.second_factor_invalid": 401,
    "auth.two_factor_already_enrolled": 409,
    "auth.two_factor_required_for_role": 409,
    "auth.step_up_required": 401,
    "auth.membership_not_found": 404,
}


def _err(code: str) -> ApiError:
    return ApiError(code, status=_STATUS.get(code, 400))


def enrollment_id_of(sealed: bytes) -> str:
    """The id ``startTwoFactorEnrollment`` answers for one pending seed.

    Derived from the sealed blob, so no column is needed to remember it and a later start, which
    seals a new seed, makes every earlier id stale. It is a digest of ciphertext: it says nothing
    about the seed, and the blob itself never leaves this process.
    """
    return "enr_" + hashlib.sha256(sealed).hexdigest()[:32]


# ------------------------------------------------------------------------------------------- SQL

_SESSION_OF = text(
    "SELECT user_id, refresh_family_id, tenant_id, auth_time FROM oaf.session_of(:hash)"
)
_DB_NOW = text("SELECT now()")
_FACTOR = text("SELECT sealed_seed, enrolled_at FROM m01_identity.two_factor WHERE user_id = :user")
# ``refused``: inside a refusal window. ``counting``: the current count's window is still open.
# Both are compared in SQL against now(), never against this process's clock.
_FACTOR_LOCKED = text(
    "SELECT sealed_seed, enrolled_at, last_used_step, failed_codes, "
    "COALESCE(codes_refused_until > now(), false) AS refused, "
    "COALESCE(failures_since > now() - interval '15 minutes', false) AS counting "
    "FROM m01_identity.two_factor WHERE user_id = :user FOR UPDATE"
)
# A good code spends its step and clears a partial count.
_SPEND = text(
    "UPDATE m01_identity.two_factor SET last_used_step = :step, failed_codes = 0, "
    "failures_since = NULL WHERE user_id = :user"
)
# One wrong code, outside a refusal window. ``fresh`` starts a new count at this failure; reaching
# the limit opens the refusal window from now.
_COUNT_WRONG = text(
    "UPDATE m01_identity.two_factor SET failed_codes = :n, "
    "failures_since = CASE WHEN CAST(:fresh AS boolean) THEN now() ELSE failures_since END, "
    "codes_refused_until = CASE WHEN CAST(:lock AS boolean) "
    "THEN now() + interval '15 minutes' ELSE codes_refused_until END "
    "WHERE user_id = :user"
)
_COUNT_FAILED_FACTOR = text(
    "INSERT INTO m01_identity.auth_counters (name, window_start, value) "
    "VALUES ('failed_second_factors', date_trunc('minute', now()), 1) "
    "ON CONFLICT (name, window_start) DO UPDATE SET value = m01_identity.auth_counters.value + 1"
)
_ENROL = text("UPDATE m01_identity.two_factor SET enrolled_at = now() WHERE user_id = :user")
_REMOVE = text("DELETE FROM m01_identity.two_factor WHERE user_id = :user")
# ``getTwoFactorStatus`` reads whether a row exists and whether it is enrolled, never the blob.
_STATE = text("SELECT enrolled_at FROM m01_identity.two_factor WHERE user_id = :user")
# ``cancelTwoFactorEnrollment`` deletes a pending row and never an enrolled one: the WHERE keeps a
# confirmation that committed first from being undone, as ``_PENDING``'s does for a second start.
# Nor one whose wrong-code count or refusal window is still open: the row carries the per-user
# count, which a start keeps, so deleting it would let cancel-and-start reset what a start cannot.
_CANCEL = text(
    "DELETE FROM m01_identity.two_factor WHERE user_id = :user AND enrolled_at IS NULL "
    "AND NOT COALESCE(codes_refused_until > now(), false) "
    "AND NOT COALESCE(failures_since > now() - interval '15 minutes', false) "
    "RETURNING user_id"
)
# A start replaces a pending seed and never an enrolled one: the WHERE on the conflict branch is
# what keeps a confirmed factor from being overwritten by a second start racing the first.
_PENDING = text(
    "INSERT INTO m01_identity.two_factor "
    "(user_id, sealed_seed, installation_key_version, enrolled_at, last_used_step) "
    "VALUES (:user, :sealed, :version, NULL, NULL) "
    "ON CONFLICT (user_id) DO UPDATE SET sealed_seed = EXCLUDED.sealed_seed, "
    "installation_key_version = EXCLUDED.installation_key_version, last_used_step = NULL "
    "WHERE m01_identity.two_factor.enrolled_at IS NULL "
    "RETURNING user_id"
)
_EMAIL = text("SELECT email FROM m01_identity.users WHERE id = :user")
_LOCK_FAMILY = text("SELECT pg_advisory_xact_lock(2, hashtext(:family))")
# Every unrevoked row of the family: A129 reads the newest unrevoked one, and a rotation copies the
# columns forward, so writing them all leaves no row of the family behind the others.
_RECORD_FACTOR = text(
    "UPDATE m01_identity.refresh_tokens SET second_factor_at = now(), second_factor_method = :m "
    "WHERE family_id = :family AND user_id = :user AND NOT revoked"
)
# The cookie of a step-up: the family's current token, live and inside both windows.
_COOKIE = text(
    "SELECT family_id, user_id FROM m01_identity.refresh_tokens "
    "WHERE hash = :hash AND NOT revoked AND superseded_at IS NULL "
    "AND now() < idle_expires_at AND now() < absolute_expires_at"
)
_COOKIE_LOCKED = text(
    "SELECT family_id FROM m01_identity.refresh_tokens "
    "WHERE hash = :hash AND NOT revoked AND superseded_at IS NULL FOR UPDATE"
)
_IS_OPERATOR = text("SELECT EXISTS (SELECT 1 FROM m01_identity.operators WHERE user_id = :user)")
_OWNS_PUBLISHER = text("SELECT oaf.owns_a_publisher_tenant()")
_SIGNED_IN_TENANTS = text(
    "SELECT DISTINCT last_tenant_id FROM m01_identity.refresh_tokens "
    "WHERE user_id = :user AND NOT revoked AND last_tenant_id IS NOT NULL"
)
# ``removeTwoFactor``'s third refusal (oaf-api#91): the caller's own workspace requires a second
# factor of its members. Asked of the tenant the caller's credential is scoped to, under that
# credential, so the definer reads the policy of the workspace the caller is actually in.
# ``confirmTwoFactorEnrollment`` asks it of each workspace the user is signed in to.
_TENANT_POLICY = text(
    "SELECT require_two_factor, is_publisher_owner FROM oaf.tenant_two_factor_policy(:tenant)"
)


@dataclass(frozen=True)
class Caller:
    """The live session a request presented, as ``oaf.session_of`` answered it."""

    user_id: uuid.UUID
    family_id: uuid.UUID | None
    tenant_id: uuid.UUID
    credential_hash: SecretStr


@dataclass(frozen=True)
class FactorState:
    """Whether the user has a confirmed factor, and whether a started one waits for its first code.
    Never the seed, the URI or the enrolment id: those are answered once, by the start."""

    enrolled: bool
    pending: bool


@dataclass(frozen=True)
class Enrollment:
    otpauth_uri: SecretStr  # carries the seed: shown once, never logged
    enrollment_id: str


class FactorCheck:
    """One user's seed opened, and a code checked and spent against it.

    Shared by the login challenge (``AccountService.complete_second_factor``) and by every
    operation of :class:`TwoFactorService`, so there is one place that decides what a good code is.
    """

    def __init__(
        self,
        engine: AsyncEngine,
        seeds: totp.SeedStore,
        audit: AuditLog,
        *,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._engine = engine
        self._seeds = seeds
        self._audit = audit
        self._clock = clock or (lambda: datetime.now(UTC))

    async def seed_of(self, user: uuid.UUID, *, enrolled: bool) -> tuple[bytes, SecretBytes] | None:
        """The sealed blob and the seed it opens to, or ``None``.

        ``enrolled`` says which row is wanted: a confirmed factor, or a pending enrolment. A blob
        that does not open **for this user** -- moved from another user's row -- is ``None``, so
        the caller answers ``auth.second_factor_invalid`` exactly as for a wrong code. Any other
        vault failure is not a wrong code and propagates.
        """
        async with no_tenant_transaction(self._engine) as conn:
            row = (await conn.execute(_FACTOR, {"user": user})).first()
        if row is None or (row.enrolled_at is not None) != enrolled:
            return None
        sealed = bytes(row.sealed_seed)
        try:
            seed = await self._seeds.open(user, sealed)
        except ApiError as exc:
            if exc.code != "vault.sealed_value_invalid":
                raise
            return None
        return sealed, seed

    async def spend(
        self,
        conn: AsyncConnection,
        user: uuid.UUID,
        opened: tuple[bytes, SecretBytes] | None,
        code: str,
        *,
        enrolled: bool,
    ) -> Verdict:
        """Check ``code`` against ``user``'s factor; a good one has its step written as the replay
        guard, and a wrong one is counted.

        Run on the caller's transaction, with the row locked, so the guard, the count and whatever
        the code authorises commit together, and so two checks for one user never overlap. The
        step is the **database** clock's (``totp.step_at``): two instances of oaf-auth must not
        disagree about which 30 seconds it is.

        ``opened`` is ``None`` when the caller could not open a seed it would accept (a stale
        enrolment id, a blob that does not open for this user): the code is then wrong whatever it
        is, and counted as one. Inside a refusal window the code is still checked, so a refused
        user costs what a wrong code costs, and then refused without being spent; the window is not
        extended by it.
        """
        row = (await conn.execute(_FACTOR_LOCKED, {"user": user})).first()
        if row is None:
            return "absent"
        step: int | None = None
        if (
            opened is not None
            and (row.enrolled_at is not None) == enrolled
            and hmac.compare_digest(bytes(row.sealed_seed), opened[0])  # not replaced since
        ):
            now = (await conn.execute(_DB_NOW)).scalar_one()
            step = totp.verify(
                opened[1], code, now_step=totp.step_at(now), last_used_step=row.last_used_step
            )
        if row.refused:
            return "refused"
        if step is not None:
            await conn.execute(_SPEND, {"user": user, "step": step})
            return "admitted"
        failures = row.failed_codes + 1 if row.counting else 1
        await conn.execute(
            _COUNT_WRONG,
            {
                "user": user,
                "n": failures,
                "fresh": not row.counting,
                "lock": failures >= FAILURE_LIMIT,
            },
        )
        return "wrong"

    async def failed(self, user: uuid.UUID, operation: str, verdict: Verdict) -> ApiError:
        """Count and audit one refused code, and answer the error to raise.

        The same ``auth.second_factor_invalid`` for every reason -- a wrong code, a refused user,
        no factor -- so the answer is no oracle for a refusal window. Counted per minute on the
        database clock and written to the installation audit as ``login_failed``, actor
        ``system:oaf-auth``, naming the user and the operation and never the code (the model is
        the failed password login, M01 amendment 25). An audit that cannot be written answers
        ``platform.unavailable``, as that path does; the per-user count has already committed.
        """
        async with no_tenant_transaction(self._engine) as conn:
            await conn.execute(_COUNT_FAILED_FACTOR)
        try:
            await self._audit.record_installation_audit(
                None,
                AuditEntry(
                    scope="installation",
                    tenant_id=None,
                    actor=SYSTEM_ACTOR,
                    source="system",
                    action="login_failed",
                    target_kind="user",
                    target_id=user_id(user),
                    before=None,
                    after={
                        "method": METHOD,
                        "operation": operation,
                        "reason": "auth.second_factor_invalid",
                        "refused": verdict == "refused",
                    },
                    at=self._clock(),
                    request_id=new_id("req"),
                ),
            )
        except Exception as exc:
            logger.error("failed second-factor audit not written: %s", type(exc).__name__)
            return ApiError("platform.unavailable", status=503)
        return _err("auth.second_factor_invalid")


class TwoFactorService:
    """``getTwoFactorStatus``, ``startTwoFactorEnrollment``, ``cancelTwoFactorEnrollment``,
    ``confirmTwoFactorEnrollment``, ``removeTwoFactor`` and ``stepUp``, as ``oaf_auth``."""

    def __init__(
        self,
        engine: AsyncEngine,
        seeds: totp.SeedStore,
        audit: AuditLog,
        sessions: SessionService,
        *,
        issuer: str = DEFAULT_ISSUER,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._engine = engine
        self._seeds = seeds
        self._sessions = sessions
        self._check = FactorCheck(engine, seeds, audit, clock=clock)
        self._issuer = issuer

    @property
    def check(self) -> FactorCheck:
        return self._check

    # --- who is calling -------------------------------------------------------------------------

    async def _session(self, conn: AsyncConnection, digest: str) -> Any:
        return (await conn.execute(_SESSION_OF, {"hash": digest})).first()

    async def caller(self, access_token: SecretStr) -> Caller:
        """The live session ``access_token`` is, or ``auth.unauthenticated``.

        Only the hash goes to the database. A value too long to be a bearer is refused before it
        is hashed, as an unknown one, so the answer does not depend on its length.
        """
        value = access_token.get_secret_value()
        if not value or len(value) > VALUE_MAX:
            raise _err("auth.unauthenticated")
        digest = bearer_hash(value)
        async with no_tenant_transaction(self._engine) as conn:
            row = await self._session(conn, digest)
        if row is None:
            raise _err("auth.unauthenticated")
        return Caller(row.user_id, row.refresh_family_id, row.tenant_id, SecretStr(digest))

    async def _still(self, conn: AsyncConnection, caller: Caller) -> None:
        """The session is still live inside the writing transaction (a logout may have raced)."""
        row = await self._session(conn, caller.credential_hash.get_secret_value())
        if row is None or row.user_id != caller.user_id:
            raise _err("auth.unauthenticated")

    async def _record(self, conn: AsyncConnection, caller: Caller) -> None:
        if caller.family_id is not None:
            await conn.execute(
                _RECORD_FACTOR, {"family": caller.family_id, "user": caller.user_id, "m": METHOD}
            )

    # --- enrolment ------------------------------------------------------------------------------

    async def start_enrollment(self, access_token: SecretStr) -> Enrollment:
        """A fresh seed, sealed for this user and held pending until a code confirms it.

        A second start before confirmation replaces the pending seed, so the earlier QR code and
        enrolment id stop working; an enrolled user is refused ``auth.two_factor_already_enrolled``
        and their factor is untouched.
        """
        caller = await self.caller(access_token)
        async with no_tenant_transaction(self._engine) as conn:
            row = (await conn.execute(_FACTOR, {"user": caller.user_id})).first()
            email = (await conn.execute(_EMAIL, {"user": caller.user_id})).scalar()
        if row is not None and row.enrolled_at is not None:
            raise _err("auth.two_factor_already_enrolled")
        seed = totp.new_seed()
        sealed = await self._seeds.seal(caller.user_id, seed)
        async with no_tenant_transaction(self._engine) as conn:
            # M03 OQ 7's barrier (oaf-api#360): M1's lock shared until this commits, and the seed
            # sealed again while it names a version that is no longer active.
            sealed = await sealed_seeds.persist_seed(
                conn, self._seeds, caller.user_id, seed, sealed
            )
            await self._still(conn, caller)
            written = (
                await conn.execute(
                    _PENDING,
                    {
                        "user": caller.user_id,
                        "sealed": sealed,
                        "version": totp.key_version(sealed),
                    },
                )
            ).first()
            if written is None:
                raise _err("auth.two_factor_already_enrolled")
        try:
            uri = totp.enrolment_uri(seed, issuer=self._issuer, account=str(email or ""))
        except ValueError:
            # An address the key-uri label cannot carry (empty, or with a colon): the user's id
            # still names the entry, and the seed is the same.
            uri = totp.enrolment_uri(seed, issuer=self._issuer, account=user_id(caller.user_id))
        return Enrollment(otpauth_uri=SecretStr(uri), enrollment_id=enrollment_id_of(sealed))

    async def state(self, access_token: SecretStr) -> FactorState:
        """``getTwoFactorStatus``: enrolled, pending, or neither, for the presenting session's user.

        A page that is opened again after a start can tell that a setup is in progress without
        starting another one, which would replace the seed an authenticator app may already hold.
        The seed itself is not re-sent: a person who no longer has it starts over.
        """
        caller = await self.caller(access_token)
        async with no_tenant_transaction(self._engine) as conn:
            row = (await conn.execute(_STATE, {"user": caller.user_id})).first()
        if row is None:
            return FactorState(enrolled=False, pending=False)
        enrolled = row.enrolled_at is not None
        return FactorState(enrolled=enrolled, pending=not enrolled)

    async def cancel_enrollment(self, access_token: SecretStr) -> None:
        """``cancelTwoFactorEnrollment``: drop a pending seed, so its QR code and enrolment id stop
        working. Nothing pending is not an error; an enrolled user is refused
        ``auth.two_factor_already_enrolled`` and their factor is untouched (removing it is
        ``removeTwoFactor``, which needs a code).

        The row carries the user's wrong-code count, and a start keeps it, so a pending setup
        whose count or refusal window is still open is not dropped: that is refused
        ``auth.second_factor_invalid``, the answer a confirmation gets then, and the row and its
        count stay until the window closes, at most 15 minutes after the last wrong code.
        """
        caller = await self.caller(access_token)
        async with no_tenant_transaction(self._engine) as conn:
            await self._still(conn, caller)
            gone = (await conn.execute(_CANCEL, {"user": caller.user_id})).first()
            if gone is None:
                row = (await conn.execute(_STATE, {"user": caller.user_id})).first()
                if row is None:
                    return
                if row.enrolled_at is not None:
                    raise _err("auth.two_factor_already_enrolled")
                raise _err("auth.second_factor_invalid")

    async def confirm_enrollment(
        self, access_token: SecretStr, enrollment_id: str, code: str
    ) -> None:
        """A code from the pending seed enrols it and counts as presenting the factor now.

        **The user's other sign-ins the enrolment gate may be holding are revoked** (oaf-api#91).
        They began before there was a factor, so none of them presented one, and the gate asks only
        whether the user is enrolled: a sign-in made with a stolen password and held at the gate
        would otherwise be let through by the owner of the account enrolling somewhere else. Each
        signs in again, with a code. What stays is ``_not_held``'s: a sign-in that needed no factor
        where it is, and is asked for a step-up before it enters a workspace that needs one.
        """
        caller = await self.caller(access_token)
        opened = await self._check.seed_of(caller.user_id, enrolled=False)
        if (
            opened is not None
            and enrollment_id
            and len(enrollment_id) <= VALUE_MAX
            and hmac.compare_digest(enrollment_id_of(opened[0]), enrollment_id)
        ):
            current = opened
        else:
            current = None  # a stale or unknown enrolment id: the code is wrong, and counted
        spare, spare_before = await self._not_held(caller)
        async with no_tenant_transaction(self._engine) as conn:
            # Before ``spend`` locks the factor row, which a step-up takes after its family's lock.
            await self._sessions.lock_user(conn, caller.user_id)
            await self._still(conn, caller)
            verdict = await self._check.spend(conn, caller.user_id, current, code, enrolled=False)
            if verdict == "admitted":
                await conn.execute(_ENROL, {"user": caller.user_id})
                await self._record(conn, caller)
                if caller.family_id is None:
                    await self._sessions.revoke_user(conn, caller.user_id)
                else:
                    await self._sessions.revoke_user_except(
                        conn,
                        caller.user_id,
                        caller.family_id,
                        spare_tenants=spare,
                        spare_before=spare_before,
                    )
        if verdict != "admitted":
            raise await self._check.failed(caller.user_id, "confirmTwoFactorEnrollment", verdict)

    async def _not_held(self, caller: Caller) -> tuple[set[uuid.UUID], datetime]:
        """The tenants whose sign-ins enrolling leaves alone, and the time that was true at.

        A tenant the user is signed in to, whose policy answers that this user needs no factor
        there. None at all for the operator, whom the first-admin gate holds in every workspace
        whatever its policy.

        Read before the enrolling transaction, because the policy is asked under the caller's own
        session. It is used only to **spare**, and only sign-ins older than the time returned, which
        the database reads first: a tenant with no answer, or a sign-in made since, is not spared.
        """
        async with no_tenant_transaction(self._engine) as conn:
            read_at: datetime = (await conn.execute(_DB_NOW)).scalar_one()
            if (await conn.execute(_IS_OPERATOR, {"user": caller.user_id})).scalar():
                return set(), read_at
            tenants = (
                (await conn.execute(_SIGNED_IN_TENANTS, {"user": caller.user_id})).scalars().all()
            )
        spare: set[uuid.UUID] = set()
        async with scope_transaction(
            self._engine, caller.credential_hash, from_uuid(caller.tenant_id, "ten")
        ) as (conn, _kind):
            for tenant in tenants:
                policy = (await conn.execute(_TENANT_POLICY, {"tenant": tenant})).first()
                if policy is not None and not (
                    policy.require_two_factor or policy.is_publisher_owner
                ):
                    spare.add(tenant)
        return spare, read_at

    async def remove(self, access_token: SecretStr, code: str) -> None:
        """Delete the factor, after a good code. Refused first, whatever the code, for the
        operator, for an owner of a publisher tenant, and for a member of a workspace that requires
        two-factor (``auth.two_factor_required_for_role``)."""
        caller = await self.caller(access_token)
        if await self._required_of_caller(caller):
            raise _err("auth.two_factor_required_for_role")
        opened = await self._check.seed_of(caller.user_id, enrolled=True)
        async with no_tenant_transaction(self._engine) as conn:
            await self._still(conn, caller)
            verdict = await self._check.spend(conn, caller.user_id, opened, code, enrolled=True)
            if verdict == "admitted":
                await conn.execute(_REMOVE, {"user": caller.user_id})
        if verdict != "admitted":
            raise await self._check.failed(caller.user_id, "removeTwoFactor", verdict)

    async def _required_of_caller(self, caller: Caller) -> bool:
        """Operator, owner of any publisher tenant in any state -- suspended included (M01
        section 3, ``removeTwoFactor``: "always") -- or a member of a workspace that requires a
        second factor of its members (oaf-api#91).

        The last of the three is what makes ``require_two_factor`` mean anything: without it a
        member held to enrolment by that setting could enrol, remove the factor again, and be held
        at the next login, and the workspace's requirement would be satisfied by nobody. M01's
        "anyone may set up or remove their own two-factor" still holds wherever the workspace does
        not require it, which is every workspace by default.

        Both halves after the operator ask a definer under the caller's **own** session: each takes
        the user from that credential, never from here. ``oaf.owns_a_publisher_tenant()`` answering
        NULL -- the credential is no longer a live session -- is a refusal, never a pass.
        ``oaf.tenant_two_factor_policy`` answers no row for a tenant that is not active (and not
        suspended under this owner), and no row is not a requirement: a workspace nobody can work
        in cannot strand anybody, and its members are held at their next login anyway.
        """
        async with no_tenant_transaction(self._engine) as conn:
            if (await conn.execute(_IS_OPERATOR, {"user": caller.user_id})).scalar():
                return True
        async with scope_transaction(
            self._engine, caller.credential_hash, from_uuid(caller.tenant_id, "ten")
        ) as (conn, _kind):
            owns = (await conn.execute(_OWNS_PUBLISHER)).scalar()
            policy = (await conn.execute(_TENANT_POLICY, {"tenant": caller.tenant_id})).first()
        if owns is not False:
            return True
        return policy is not None and bool(policy.require_two_factor)

    # --- step-up --------------------------------------------------------------------------------

    async def step_up(self, access_token: SecretStr, cookie: SecretStr, code: str) -> None:
        """Record a second factor on the family the access token **and** the cookie belong to.

        An access token and a cookie of different families -- or of different users -- are
        ``auth.refresh_invalid`` before any code is read, so a step-up never lands on a family the
        caller did not present both halves of. The family lock is the one every revocation takes,
        so a logout racing this either revokes the family first, and the cookie is refused here, or
        waits for the factor to be recorded and then revokes it with the rest.
        """
        caller = await self.caller(access_token)
        cookie_hash = hashlib.sha256(cookie.get_secret_value().encode()).hexdigest()
        async with no_tenant_transaction(self._engine) as conn:
            presented = (await conn.execute(_COOKIE, {"hash": cookie_hash})).first()
        if (
            presented is None
            or caller.family_id is None
            or presented.family_id != caller.family_id
            or presented.user_id != caller.user_id
        ):
            raise _err("auth.refresh_invalid")
        opened = await self._check.seed_of(caller.user_id, enrolled=True)
        async with no_tenant_transaction(self._engine) as conn:
            await conn.execute(_LOCK_FAMILY, {"family": str(caller.family_id)})
            held = (await conn.execute(_COOKIE_LOCKED, {"hash": cookie_hash})).first()
            if held is None or held.family_id != caller.family_id:
                raise _err("auth.refresh_invalid")
            await self._still(conn, caller)
            verdict = await self._check.spend(conn, caller.user_id, opened, code, enrolled=True)
            if verdict == "admitted":
                await self._record(conn, caller)
        if verdict != "admitted":
            raise await self._check.failed(caller.user_id, "stepUp", verdict)
