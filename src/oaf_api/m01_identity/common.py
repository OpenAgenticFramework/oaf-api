# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""What every M1 service reads about the credential in scope, and M1's error statuses.

Everything here runs inside a transaction opened by the kernel's ``scoped_transaction`` (or, for the
resolver, ``scope_transaction``): the database derives the tenant from the credential hash and
tenant pair on every statement, so nothing read here can belong to another tenant. ``oaf_app`` holds
no privilege on ``oaf.credentials`` or ``oaf.memberships``; it reads them only through the context
functions and ``oaf.member_profiles()``.
"""

import uuid
from dataclasses import dataclass
from typing import Literal, cast

from oaf_kernel.contracts.m01_identity import ROLE_ORDER, Role
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, to_uuid
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection

CredentialKindName = Literal[
    "session", "api_key", "run", "delegation", "job", "approval_link", "file_link"
]

# Contract section 5, plus the kernel and M2 codes M1 raises.
STATUS: dict[str, int] = {
    "auth.unauthenticated": 401,
    "auth.forbidden": 403,
    "auth.credential_kind_not_accepted": 403,
    "auth.membership_not_found": 404,
    "auth.already_member": 409,
    "auth.last_owner": 409,
    "auth.role_too_high": 403,
    # createPasswordResetLink: the target account is not this tenant's alone (another tenant's
    # member, the installation operator, or a user with a second factor enrolled).
    "auth.reset_link_not_allowed": 403,
    "auth.invitation_invalid": 404,
    "auth.invitation_expired": 410,
    "auth.invitation_email_mismatch": 403,
    "auth.team_not_found": 404,
    "auth.team_name_taken": 409,
    "auth.resource_not_found": 404,
    "auth.action_not_shareable": 400,
    "auth.expiry_required": 400,
    # oaf-api#16. Taken from the kernel's own map (``oaf_kernel.fakes.m01_identity``), which is
    # the canonical one -- the fake and the real module answer the same contract, so a status that
    # disagreed would be a difference the contract suite cannot see (it compares codes, not
    # statuses) and the OpenAPI document would publish.
    #
    # ``auth.step_up_required`` is **401, not 403**: the caller is being asked to authenticate
    # again, more strongly, rather than told it may never do this. Worth stating because 403 is
    # the guess, and the two produce different behaviour in a UI -- a 401 is what drives a re-auth
    # prompt.
    "auth.operator_required": 403,
    "auth.step_up_required": 401,
    "auth.two_factor_enrolment_required": 403,
    "auth.api_key_not_found": 404,
    "auth.rotation_not_allowed": 403,
    # Run scopes and broker tokens (oaf-api#290), taken from the kernel's own map for the reason
    # given above. ``broker_token_invalid`` is **401**: the broker is presenting a credential that
    # does not admit it, which is the same shape of answer the resolver gives a bad bearer, and it
    # is the one answer for unknown, revoked, expired, wrong-source and ended-run.
    # ``broker_token_unbound`` is **403** (oaf-api#26, contract section 5): a live token presented
    # before its box was bound. Only a holder of the token can be told so, and its hash is 256
    # random bits, so the distinction reveals nothing to anyone else. ``already_bound`` is 409:
    # the second write conflicts.
    "auth.run_scope_exists": 409,
    "auth.broker_token_invalid": 401,
    "auth.broker_token_unbound": 403,
    "auth.broker_token_already_bound": 409,
    "request.validation": 422,
    "tenant.suspended": 403,
    "tenant.deleted": 410,
    # createPasswordResetLink when its audit entry cannot be written (oaf-api#268).
    "platform.unavailable": 503,
    # oaf-api#226. ``configureSignInProvider`` puts the client secret in M3, so a process with no
    # master-key volume or no vault service login cannot complete it, and says so with M3's own
    # code and status rather than a 500 or a 404. It is the one code here M1 does not raise itself.
    "vault.unavailable": 503,
}


def err(code: str) -> ApiError:
    return ApiError(code, status=STATUS.get(code, 400))


def names_nothing(value: str, prefix: str, code: str) -> uuid.UUID:
    """The UUID inside a prefixed id, or ``code`` -- the same answer a missing one gets.

    A malformed id names nothing this tenant has, which is the same fact as an id that names
    nothing, so it is the same answer: ``request.bad_id`` here would tell a caller which of its two
    mistakes it made about a row it may not see either way. The same reading M4's service gives a
    malformed provider id and M3 a malformed secret id; this is M1's copy rather than an import,
    because a module does not reach into another module's code.

    The tenant isolation suite is what requires it: it asks every id-taking write route for a
    well-formed unused id, a **malformed** one and the other tenant's own, and fails unless all
    three answer identically -- otherwise the difference between them is an oracle.
    """
    try:
        return to_uuid(value, prefix)
    except ApiError:
        raise err(code) from None


def at_least(role: Role, minimum: Role) -> bool:
    return ROLE_ORDER.index(role) >= ROLE_ORDER.index(minimum)


def user_id(value: uuid.UUID) -> str:
    return from_uuid(value, "usr")


def membership_id(value: uuid.UUID) -> str:
    return from_uuid(value, "mbr")


def api_key_id(value: uuid.UUID) -> str:
    return from_uuid(value, "key")


@dataclass(frozen=True)
class CredentialFacts:
    """The credential in scope, as the database derives it."""

    kind: CredentialKindName
    subject: uuid.UUID | None
    credential_id: uuid.UUID


_FACTS = text(
    "SELECT oaf.current_credential_kind() AS kind, oaf.current_subject() AS subject, "
    "oaf.current_credential_id() AS credential_id"
)


_IS_RESTORE = text("SELECT oaf.current_credential_is_restore()")


async def is_restore_session(conn: AsyncConnection) -> bool:
    """Whether the credential in scope is a restore session (``auth_method = 'restore'``).

    Admitted to ``restoreCurrentTenant`` and reads only, whatever its tenant's state (M01 section
    3, ruling R16): every write M1 decides refuses it, and ``authorize`` admits it to
    ``reads_only`` actions alone."""
    return bool((await conn.execute(_IS_RESTORE)).scalar())


async def credential_facts(conn: AsyncConnection) -> CredentialFacts | None:
    """The live credential in scope, or ``None`` when the database knows none."""
    row = (await conn.execute(_FACTS)).one()
    if row.kind is None or row.credential_id is None:
        return None
    return CredentialFacts(
        kind=cast(CredentialKindName, row.kind),
        subject=row.subject,
        credential_id=row.credential_id,
    )


@dataclass(frozen=True)
class Standing:
    """The caller's role in the tenant in scope, re-read on every call (contract step 2)."""

    role: Role
    membership: uuid.UUID | None  # a session's own membership; None for an API key


_SESSION_ROLE = text(
    "SELECT p.membership_id, p.role FROM oaf.member_profiles() p "
    "WHERE p.user_id = oaf.current_subject()"
)
_KEY_ROLE = text(
    "SELECT k.role FROM m01_identity.api_keys k "
    "WHERE k.tenant_id = oaf.current_tenant() AND k.id = oaf.current_credential_id() "
    "AND k.revoked_at IS NULL AND k.expires_at > now()"
)


async def standing(conn: AsyncConnection, facts: CredentialFacts) -> Standing | None:
    """The membership role of a session, or an API key's own role; ``None`` for anything else."""
    if facts.kind == "session":
        row = (await conn.execute(_SESSION_ROLE)).first()
        return None if row is None else Standing(cast(Role, row.role), row.membership_id)
    if facts.kind == "api_key":
        key = (await conn.execute(_KEY_ROLE)).first()
        return None if key is None else Standing(cast(Role, key.role), None)
    return None


def actor_id(facts: CredentialFacts) -> str | None:
    """The boundary id a share or a ``created_by`` names for this caller: the user of a session,
    the key itself for an API key (never the user who minted it), ``None`` otherwise."""
    if facts.kind == "session" and facts.subject is not None:
        return user_id(facts.subject)
    if facts.kind == "api_key":
        return api_key_id(facts.credential_id)
    return None
