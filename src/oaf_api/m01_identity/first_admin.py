# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M1's two ``SetupHooks`` row writers: the first admin (A131) and operator recovery (A132).

M01 section 2, ``SetupHooks``; contract M17 sections 2c and 3 (oaf-api#242). This is what
``SetupHooksNotBuilt`` stood in for: M17's first-run routes call it, as ``oaf_app``, with the setup
link they were presented and nothing else.

**``createFirstAdmin`` is one transaction, and the order inside it is the design.** Contract M17
section 3 requires A131 and M2's ``create_personal_tenant`` together, with the ``ui_origin``
recorded under the same link, so a failure anywhere rolls all of it back and the link can be used
again. Five steps on one connection, in this order:

1. **An advisory lock on the presented link, then a re-read of the link under it.** Namespace 3,
   which ``accounts.py`` reserved for A131. A second request presenting the same link waits here,
   holding nothing, and once the first commits it re-reads a spent link and answers
   ``setup.token_invalid`` -- rather than reaching M2's definer and being refused from inside it.
2. **M2's tenant creation**, which writes the workspace, its ``oaf.tenant_links`` row, the
   ``create`` lifecycle row by ``setup`` -- in state ``pending_key`` -- the owner membership (A3)
   and the durable job that will key the workspace. **Not the key itself**: M3's key worker
   creates the first workspace's key, exactly as it does for a sign-up (coordinator ruling on
   oaf-api#277), in the pass the route runs right after this transaction commits. The master key
   and the first installation key already exist by then: the route makes them under the setup link
   before it calls this (ruling of 2026-11-05 on oaf-api#242), because enrolment seals with the
   installation key. It takes the
   owner's user id as an argument, which is why that id is minted here, before anything is
   written, and not inside A131.
3. **A131**, which writes the user, the operator row, the password login method and the one-time
   login handoff -- and answers the membership id from step 2. It refuses unless **no user exists
   at all** (``auth.setup_already_done``), unless the link is a live **first-run** one, and unless
   the membership it is about to answer belongs to a tenant created by **this** transaction for
   **this** user. Those three are what make minting the id here safe; the reasoning is in M1's
   ``0019_first_admin_rows``.
4. **A35**, the ``ui_origin`` under the same link, through M17's own service on the lent
   transaction. The address was already refused with a 400 by the route if it is malformed, before
   anything was written and before the link was spent.
5. **A32**, which spends the link. Last, because steps 2 and 4 each validate it against the row
   they read: consuming it first would make both refuse the transaction that consumed it.

**Why the refusal order costs a rollback and why that is the right trade.** A second
``createFirstAdmin`` on a live link reaches ``auth.setup_already_done`` only after step 1 has
written a workspace, which is then rolled back. The alternative -- A131 first, minting the user id
itself -- cannot answer ``FirstAdmin.membership_id``, because the membership does not exist until
step 1 has run. A wasted rollback on a request that was going to fail anyway is cheaper than a
contract field filled with something that is not the membership.

**``recoverOperatorAccess`` is one definer call and needs no composition.** A132 consumes the
recovery link itself (ruled 2026-11-03, security check), so there is nothing here to order and
nothing for this module to spend. It consumes **before** it looks the address up, and answers an
address that is not the operator's with ``NULL`` rather than a refusal, so that transaction commits
with the link spent; this module turns the ``NULL`` into ``auth.user_not_found`` after the commit.
One recovery link therefore tests one address (ruled on oaf-api#277, 2026-11-05).

**No secret value is logged, returned or put in an error.** The password is hashed off the event
loop and the hash is never read back; the handoff code is minted here, stored only as its sha256
and returned once inside a ``SecretStr``; the link reaches this module as a ``SecretStr`` and
leaves it only as the hash M17's own service takes of it, so this module never decides what is
hashed. A database error that is not one of the declared refusals becomes a 500 **with the original
exception dropped**, because that exception carries the statement's bound parameters -- the password
hash, the handoff hash and the link's hash among them.
"""

import asyncio
import hashlib
import logging
import secrets
import uuid
from collections.abc import Sequence
from contextlib import AbstractAsyncContextManager
from typing import Any, Protocol

from argon2 import PasswordHasher
from oaf_kernel.contracts.m01_identity import FirstAdmin, OperatorRecovery
from oaf_kernel.db.scope import no_tenant_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_api.m01_identity.accounts import (
    EMAIL_MAX,
    LANGUAGES,
    NAME_MAX,
    PASSWORD_MAX,
    PASSWORD_MIN,
)

__all__ = ["InstallationSetup", "PersonalTenancy", "PostgresSetupHooks"]

logger = logging.getLogger(__name__)

_HANDOFF_BYTES = 32  # 256 random bits, as every other bearer value M1 mints
_VERIFIER = 64  # the sha256 hex the browser's verifier arrives as


class PersonalTenancy(Protocol):
    """``M02.create_personal_tenant``, run on this transaction (A56, the ``setup`` path)."""

    def joined(self, conn: AsyncConnection) -> AbstractAsyncContextManager[None]: ...

    async def create_personal_tenant(
        self,
        name: str,
        language: str,
        owner_user_id: str,
        setup_token_hash: str | None = None,
    ) -> Any: ...


class InstallationSetup(Protocol):
    """What M17 lends the first-run transaction: the hash of a link, the recorded origins, A35
    and A32, each on the connection this module opened (contract M17 section 3)."""

    def joined(self, conn: AsyncConnection) -> AbstractAsyncContextManager[None]: ...

    def token_hash(self, token: SecretStr) -> str: ...

    async def setup_token_is_valid(self, token: SecretStr, purpose: Any) -> bool: ...

    async def recorded_origins(self) -> Any: ...

    async def write_origins(
        self,
        api_public_origin: str,
        ui_origins: Sequence[str],
        *,
        token: SecretStr | None = None,
    ) -> Any: ...

    async def consume_setup_token(self, token: SecretStr, purpose: Any) -> bool: ...


# M01 section 5 and M17 section 5, for the codes A131 and A132 raise. Only a code in this set
# becomes an ``ApiError``, so no other database text can reach a caller and a genuine privilege
# fault stays a 500 rather than being reported as a refusal the caller could act on.
DEFINER_CODES: dict[str, int] = {
    "auth.setup_already_done": 409,
    "auth.user_not_found": 404,
    "setup.token_invalid": 401,
    "request.validation": 400,
}

# Namespace 3 of M1's advisory locks is the setup link (``accounts.py`` reserved it for A131).
# Taken as the **first** statement of the transaction rather than left to A131, which takes it too:
# M2's tenant creation runs before A131 and validates the link itself, so without the lock here
# two requests presenting the same link both reach that call, and the second meets a link the first
# has already spent -- a ``42501`` from another module's definer, which is a 500 and not an answer.
# With the lock first, the second waits, then re-reads the link below and answers
# ``setup.token_invalid``. Re-acquiring it inside A131 is free: this transaction already holds it.
_LOCK_LINK = text("SELECT pg_advisory_xact_lock(3, hashtext(:token))")
_CREATE_FIRST_ADMIN = text(
    "SELECT user_id, membership_id FROM oaf.create_first_admin_rows("
    "    :user, :email, :name, :language, :password_hash, :verifier_hash, :handoff_hash, :token)"
)
_RESET_OPERATOR = text(
    "SELECT oaf.reset_operator_rows("
    "    :email, :password_hash, :verifier_hash, :handoff_hash, :token) AS user_id"
)


def _refusal_or_internal(exc: DBAPIError) -> ApiError:
    """A131's or A132's declared refusal, or a 500 that carries none of the failed statement.

    **The original exception is not chained**, and not only through ``from None``: that clears
    ``__cause__`` but leaves the database exception on ``__context__``, where anything walking the
    chain can still read the statement and its bound parameters -- which here are a password hash,
    a handoff hash and the hash of a setup link. So the error is raised outside the ``except``
    block by the callers below, and nothing of the statement is attached to it.
    """
    orig = exc.orig
    sqlstate = getattr(orig, "sqlstate", None)
    if sqlstate == "P0001":
        code = getattr(getattr(orig, "diag", None), "message_primary", None)
        if isinstance(code, str) and code in DEFINER_CODES:
            return ApiError(code, status=DEFINER_CODES[code])
    # The SQLSTATE by name and nothing else: enough to find the fault in the database's own log,
    # and it carries no argument of the failed statement.
    logger.error("the first-run write failed with SQLSTATE %s", sqlstate)
    return ApiError("platform.internal", status=500)


def _email(value: str) -> str:
    """Trimmed, kept as entered for display, compared as ``lower()`` in SQL (ruling 7)."""
    email = value.strip()
    local, at, domain = email.rpartition("@")
    if not at or not local or not domain or len(email) > EMAIL_MAX:
        raise ApiError("request.validation", status=400, details={"field": "email"})
    return email


def _password(value: SecretStr) -> str:
    """The password, in code points, never trimmed -- ``accounts.py``'s rule, written once here
    because this path does not run in ``oaf-auth`` and cannot call that module's private form."""
    raw = value.get_secret_value()
    if len(raw) > PASSWORD_MAX:
        raise ApiError("request.validation", status=400, details={"field": "password"})
    if len(raw) < PASSWORD_MIN:
        raise ApiError("auth.weak_password", status=400)
    return raw


def _name(value: str) -> str:
    name = value.strip()
    if not name or len(name) > NAME_MAX:
        raise ApiError("request.validation", status=400, details={"field": "name"})
    return name


def _language(value: str) -> str:
    if value not in LANGUAGES:
        raise ApiError("request.validation", status=400, details={"field": "language"})
    return value


def _verifier(value: str) -> str:
    """The browser's verifier hash, exactly as ADR 0009 point 4 has it: lower-case hex sha256."""
    if len(value) != _VERIFIER or any(c not in "0123456789abcdef" for c in value):
        raise ApiError("request.validation", status=400, details={"field": "verifier_hash"})
    return value


class PostgresSetupHooks:
    """``SetupHooks``'s two row writers over this process's own login (``oaf_app``).

    ``register_service_identity`` is **not** here: it runs as ``oaf_maint`` from the operator
    command and has its own class (``service_identity.py``), which is why this one is safe to wire
    into the API process.
    """

    def __init__(
        self,
        engine: AsyncEngine,
        tenancy: PersonalTenancy,
        setup: InstallationSetup,
        *,
        hasher: PasswordHasher | None = None,
    ) -> None:
        self._engine = engine
        self._tenancy = tenancy
        self._setup = setup
        self._hasher = hasher or PasswordHasher()

    async def _hash(self, password: str) -> str:
        return await asyncio.to_thread(self._hasher.hash, password)

    @staticmethod
    def _handoff() -> tuple[SecretStr, str]:
        """A login handoff code and what is stored for it: the code's sha256 and nothing else."""
        code = secrets.token_urlsafe(_HANDOFF_BYTES)
        return SecretStr(code), hashlib.sha256(code.encode()).hexdigest()

    async def create_first_admin(
        self,
        email: str,
        password: SecretStr,
        name: str,
        language: str,
        verifier_hash: str,
        *,
        setup_token: SecretStr,
        ui_origin: str,
        workspace_name: str | None = None,
    ) -> FirstAdmin:
        """The first admin, their first workspace and their login handoff, in one transaction.

        **Three inputs beyond what the kernel's ``SetupHooks`` declares**, and each is required by
        contract M17 section 3 rather than chosen here: the **link**, because A131 and A35 are
        admitted by it and A32 spends it; the **ui_origin**, because it is recorded under that same
        link in the same transaction; and the **workspace name**, because the first workspace is
        created in it. Flagged for the contract text rather than worked around -- the shape the
        contract requires is the shape built here.
        """
        address = _email(email)
        secret = _password(password)
        display = _name(name)
        tongue = _language(language)
        verifier = _verifier(verifier_hash)
        workspace = _name(workspace_name) if workspace_name else display
        token = self._setup.token_hash(setup_token)
        password_hash = await self._hash(secret)
        code, handoff_hash = self._handoff()
        # Minted here because M2's tenant creation takes the owner's user id and runs first; A131
        # is what makes that safe (see the module docstring and M1's own 0019).
        user = uuid.uuid4()
        failure: ApiError | None = None
        try:
            async with no_tenant_transaction(self._engine) as conn:
                await conn.execute(_LOCK_LINK, {"token": token})
                async with self._setup.joined(conn):
                    # Under the lock, so a link spent by a request that has just committed is
                    # ``setup.token_invalid`` here rather than a refusal from inside M2's definer.
                    # A131 asks A135 again and is the wall; this read picks the answer.
                    if not await self._setup.setup_token_is_valid(setup_token, "first_run"):
                        raise ApiError("setup.token_invalid", status=401)
                    recorded = await self._setup.recorded_origins()
                # The **recorded** pair, not the effective one: an install that has recorded
                # nothing answers this process's deployment configuration, and writing that back
                # would record origins the operator never chose as though they had. So the UI list
                # starts empty and ends with exactly the address the setup screens were served
                # from, and an install whose operator already recorded a list keeps it, with this
                # address first. Deduplicated, because A35 replaces the whole pair and a repeated
                # origin is not a second origin.
                #
                # ``api_public_origin`` has no such choice: the column is NOT NULL and A35 checks
                # the grammar, so an install that has recorded none is written this process's own,
                # which is the only thing that knows the layout before setup runs (contract M17
                # open question 6). The operator's settings screen can change it afterwards.
                api = recorded.origins.api_public_origin
                uis = (
                    [ui_origin]
                    if not recorded.recorded
                    else [ui_origin, *(o for o in recorded.origins.ui_origins if o != ui_origin)]
                )
                async with self._tenancy.joined(conn):
                    await self._tenancy.create_personal_tenant(
                        workspace, tongue, from_uuid(user, "usr"), token
                    )
                row = (
                    await conn.execute(
                        _CREATE_FIRST_ADMIN,
                        {
                            "user": user,
                            "email": address,
                            "name": display,
                            "language": tongue,
                            "password_hash": password_hash,
                            "verifier_hash": verifier,
                            "handoff_hash": handoff_hash,
                            "token": token,
                        },
                    )
                ).one()
                async with self._setup.joined(conn):
                    await self._setup.write_origins(api, uis, token=setup_token)
                    if not await self._setup.consume_setup_token(setup_token, "first_run"):
                        raise ApiError("setup.token_invalid", status=401)
        except DBAPIError as exc:
            failure = _refusal_or_internal(exc)
        except ApiError as exc:
            # M17's and M2's services turn their own database errors into an ``ApiError`` before
            # they leave (``PostgresSetup._rows`` raises its 500 outside its ``except``), so a
            # refusal from inside A35 or A32 arrives here as an ``ApiError`` and never as a
            # ``DBAPIError``. A declared refusal (4xx) is the answer; a 5xx is asked the question
            # below like any other.
            if exc.status < 500:
                raise
            # A fresh error with the same code, so nothing another module chained onto its own
            # (a database exception and its bound parameters) leaves with it.
            failure = ApiError(exc.code, status=exc.status)
        if failure is not None:
            # **A 500 here is asked one more question before it is answered.** Three of the five
            # steps validate the link against the row they read, and ``oaf-admin setup-link``
            # replaces that row without taking this transaction's advisory lock -- it does not
            # know which link is in flight. So a link replaced after the read above and before A35
            # refuses with ``42501`` from inside M17's definer, which is not a declared refusal
            # and would be reported as an internal error for something the caller can act on. The
            # transaction has already rolled back, so this read is of committed state: if the link
            # is no longer a live first-run one, the honest answer is ``setup.token_invalid``.
            if failure.status >= 500 and not await self._link_still_live(setup_token):
                raise ApiError("setup.token_invalid", status=401)
            raise failure
        return FirstAdmin(
            user_id=from_uuid(row.user_id, "usr"),
            membership_id=from_uuid(row.membership_id, "mbr"),
            handoff_code=code,
        )

    async def _link_still_live(self, setup_token: SecretStr) -> bool:
        """Whether the link is still a live first-run one, read after the rollback.

        Its own failure answers ``True``: a database that cannot be read says nothing about the
        link, and reporting ``setup.token_invalid`` on a read that did not happen would turn an
        outage into a refusal the caller would act on by asking for a new link they do not need.
        """
        try:
            return await self._setup.setup_token_is_valid(setup_token, "first_run")
        except Exception:  # noqa: BLE001 -- see the docstring: a failed read decides nothing
            logger.error("the setup link could not be re-read after a failed first-run write")
            return True

    async def reset_operator_access(
        self,
        email: str,
        password: SecretStr,
        verifier_hash: str,
        *,
        setup_token: SecretStr,
    ) -> OperatorRecovery:
        """The operator's new password, every session and family revoked, two-factor removed.

        One call: A132 consumes the recovery link itself, so this method composes nothing and
        spends nothing. A132 consumes **before** it looks the address up and answers an address
        that is not the operator's with ``NULL`` instead of a refusal, so its transaction commits
        with the link spent and nothing else written. This method answers that ``NULL`` with
        ``auth.user_not_found`` after the commit: a wrong address costs the link, so one link
        cannot be replayed against address after address.
        """
        address = _email(email)
        secret = _password(password)
        verifier = _verifier(verifier_hash)
        password_hash = await self._hash(secret)
        code, handoff_hash = self._handoff()
        failure: ApiError | None = None
        try:
            async with no_tenant_transaction(self._engine) as conn:
                row = (
                    await conn.execute(
                        _RESET_OPERATOR,
                        {
                            "email": address,
                            "password_hash": password_hash,
                            "verifier_hash": verifier,
                            "handoff_hash": handoff_hash,
                            "token": self._setup.token_hash(setup_token),
                        },
                    )
                ).one()
        except DBAPIError as exc:
            failure = _refusal_or_internal(exc)
        if failure is not None:
            raise failure
        if row.user_id is None:
            # Committed: the link is spent, and nothing else was written.
            raise ApiError("auth.user_not_found", status=404)
        return OperatorRecovery(user_id=from_uuid(row.user_id, "usr"), handoff_code=code)
