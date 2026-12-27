# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Members, invitations, teams, sharing and the tenant auth policy (M01 section 3).

Every operation runs in one ``scoped_transaction`` under the caller's credential: the tenant is the
one the database derives, never an argument, and every table here sits behind the tenant wall.
Membership writes go through the ``oaf`` definers (A2, A4, A5); reads of members through
``oaf.member_profiles()`` (A6). Each change writes its event to ``m01_identity.outbox`` in the same
transaction (ruling R10) and is audited through M13's ``AuditLog`` once it has committed.

The rules from the contract and the fake (its reference behaviour):

* admin operations need an admin or owner, in an active tenant;
* nobody grants a role above their own, nor changes or removes a member who holds one;
* the last owner can be neither demoted nor removed (the definers check again, under a lock);
* sharing never leaves the tenant: a share names a team or a member of the caller's tenant only.
"""

import logging
import secrets
import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal, Protocol, cast

from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import ROLE_ORDER, Role, TargetRef
from oaf_kernel.contracts.m13_observability import AuditLog, Email, EmailOutcomes
from oaf_kernel.db import scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, to_uuid
from oaf_kernel.internal import current_connection
from oaf_kernel.internal.idempotency import idempotency_key
from oaf_kernel.pagination import Page, PageParams, decode_cursor, encode_cursor
from pydantic import BaseModel, SecretStr
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_api.m01_identity import invitation_code
from oaf_api.m01_identity.authorize import ActionRegistry, TenancyReads
from oaf_api.m01_identity.bearer import bearer_hash, new_value
from oaf_api.m01_identity.common import (
    CredentialFacts,
    Standing,
    actor_id,
    api_key_id,
    at_least,
    credential_facts,
    err,
    is_restore_session,
    membership_id,
    names_nothing,
    standing,
    user_id,
)
from oaf_api.m01_identity.reset_token import new_admin_reset_token
from oaf_api.m01_identity.sessions import RecordedOrigins, ui_link

logger = logging.getLogger(__name__)

# M13's ``SendResult.email_id`` prefix (contract M13 section 2).
EMAIL_ID_PREFIX = "eml"


class InvitationMail(Email, EmailOutcomes, Protocol):
    """M13 as M1 uses it: the sender, and what became of an invitation's mail."""


MEMBER_KINDS = frozenset({"session", "api_key"})
SESSION_ONLY = frozenset({"session"})
# rotateCurrentApiKey: the key rotates itself, so there is nothing for a session to rotate.
KEY_ONLY = frozenset({"api_key"})
# The ceiling on a key's life is ruling R39's one year, and it lives in SQL only:
# ``oaf.mint_api_key`` refuses an expiry outside ``(now(), now() + interval '1 year']`` with 22023,
# and ``api_keys``' ``CHECK (expires_at <= created_at + interval '1 year')`` holds the same ceiling
# from the other side.
#
# **There is deliberately no Python constant for it** (oaf-api#223). There was one --
# ``MINTED_KEY_LIFETIME``, compared against ``datetime.now(UTC)`` in ``create_api_key`` -- and a
# second copy of a limit is a second answer to it, which on a process clock could only disagree
# with the database. Running behind, it refused expiries the database would have accepted. Running
# ahead by d, it refused ordinary short-lived keys as already expired *and* accepted an expiry up
# to ``now() + 1 year + d``, which the definer then refused with a 22023 this module did not map,
# so the caller got a 500 where the answer was ``request.validation``. The two also disagreed at
# the boundary whatever the clocks did: ``timedelta(days=365)`` is not ``interval '1 year'`` across
# a leap day.
#
# Ninety days was the cap while the one-argument minter hardcoded that as the credential's expiry;
# oaf-api#16 made the expiry the caller's. It survives as the *default* a buyer's first key is
# created with, which is a settings column (installation_auth_settings.buyer_first_key_lifetime)
# applied in SQL as ``least(now() + lifetime, now() + interval '1 year')``, and was never this
# constant.
INVITATION_LINK = "/auth/invitation#token={token}"
# The page a reset token is redeemed on. The same spelling as ``AccountService``'s, because the two
# paths write the same kind of ``password_reset`` row and the user lands on the same page whichever
# of them mailed it; ``test_the_reset_page_is_the_one_the_self_service_reset_sends`` pins that.
RESET_LINK = "/auth/reset-password#token={token}"
# createPasswordResetLink's audit actions (oaf-api#268), in the ``identity.*`` form every other M1
# action takes. Neither is an event: M01 section 4 declares none for this operation, so nothing goes
# to the outbox.
RESET_AUDIT_ACTION = "identity.member.password_reset_link_created"
RESET_REFUSED_AUDIT_ACTION = "identity.member.password_reset_link_refused"
# The codes ``m01_identity.issue_member_reset_token`` raises with SQLSTATE P0001, and nothing else
# becomes an ApiError: any other database error stays a 500 rather than turning into a plausible
# refusal. ``auth.forbidden`` is the definer's own copy of the admin check the service makes first.
RESET_DEFINER_CODES = frozenset(
    {
        "auth.forbidden",
        "auth.membership_not_found",
        "auth.role_too_high",
        "auth.reset_link_not_allowed",
    }
)
# The definer's refusals that are audited (M01: "every refusal of a tenant action"; M13: "refusals
# that matter are audited"). ``auth.forbidden`` is not among them: the definer's copy is unreachable
# behind the service's own admin check, which refuses first and writes nothing, as every M1 admin
# write's admin check does.
RESET_AUDITED_REFUSALS = frozenset(
    {"auth.membership_not_found", "auth.role_too_high", "auth.reset_link_not_allowed"}
)

# ---------------------------------------------------------------------------------- views


class Member(BaseModel):
    membership_id: str
    user_id: str
    name: str
    email: str
    language: Literal["en", "es"]
    role: Role


class InvitationView(BaseModel):
    invitation_id: str
    email: str
    role: Role
    team_ids: list[str]
    state: Literal["pending", "accepted", "revoked", "expired"]
    expires_at: datetime
    link: str | None = None
    # The one-time code (oaf-ui#28), shown ``XXXX-XXXX``: returned by ``createInvitation`` alone,
    # beside ``link``, when email delivery is not configured or the caller is the installation
    # operator. Only its argon2 hash is stored, so ``listInvitations`` can never carry it.
    code: str | None = None
    # Whether ``createInvitation`` also emailed the link. Null in ``listInvitations``.
    sent: bool | None = None
    # Set on a pending invitation whose mail M13 gave up on: the reason word
    # (``smtp_connect_failed``, ``smtp_auth_refused``...). The invited person never got the link,
    # so the admin knows to invite again or share it another way.
    delivery_error: str | None = None


class ResetLinkView(BaseModel):
    """``createPasswordResetLink``'s answer: a copyable link, or the news that mail went out.

    ``link`` is set only when email delivery is not configured, as ``InvitationView.link`` is: a
    reset token is a bearer value that sets a password, so it is returned to the caller only when
    there is no other way to deliver it.
    """

    link: str | None = None
    sent: bool


class Team(BaseModel):
    team_id: str
    name: str


class ShareView(BaseModel):
    team_id: str | None = None
    user_id: str | None = None
    actions: list[str]


class ResourceAccess(BaseModel):
    created_by: str
    shares: list[ShareView]


class AuthPolicy(BaseModel):
    require_two_factor: bool


class RoleView(BaseModel):
    role: Role
    actions: list[str]


class ApiKeyCreated(BaseModel):
    api_key_id: str
    name: str
    role: Role
    expires_at: datetime
    value: SecretStr


class ApiKeyView(BaseModel):
    """One key as ``listApiKeys`` and ``updateApiKey`` answer it (M01 section 3).

    **No hash, and no value.** The value is returned once, by ``createApiKey`` and
    ``rotateCurrentApiKey``, and the hash lives only in ``oaf.credentials`` -- it is a bearer value
    at the database layer and never leaves it (rules 6). ``revoked`` is a boolean rather than the
    ``revoked_at`` timestamp the column holds, because that is the shape ``ApiKeyInfo`` compares.
    """

    api_key_id: str
    name: str
    role: Role
    created_at: datetime
    expires_at: datetime
    last_used_at: datetime | None
    revoked: bool


@dataclass
class _Caller:
    facts: CredentialFacts
    held: Standing
    actor: str
    events: list[tuple[str, dict[str, Any], str, str]] = field(default_factory=list)


# ---------------------------------------------------------------------------------- SQL

_PROFILES = text(
    "SELECT p.membership_id, p.user_id, p.role, p.email, p.name, p.language "
    "FROM oaf.member_profiles() p ORDER BY p.membership_id"
)
_OUTBOX = text(
    "INSERT INTO m01_identity.outbox (tenant_id, type, actor, payload) "
    "VALUES (oaf.current_tenant(), :type, CAST(:actor AS jsonb), CAST(:payload AS jsonb))"
)
_SET_ROLE = text("SELECT oaf.set_member_role(CAST(:m AS uuid), :role)")
_REMOVE = text("SELECT oaf.remove_membership(CAST(:m AS uuid))")
_FORGET_MEMBER_TEAMS = text(
    "DELETE FROM m01_identity.team_members "
    "WHERE tenant_id = oaf.current_tenant() AND membership_id = CAST(:m AS uuid)"
)
_FORGET_MEMBER_SHARES = text(
    "DELETE FROM m01_identity.shares "
    "WHERE tenant_id = oaf.current_tenant() AND user_id = CAST(:u AS uuid)"
)
_TEAMS_EXIST = text(
    "SELECT count(*) FROM m01_identity.teams "
    "WHERE tenant_id = oaf.current_tenant() AND id = ANY (CAST(:ids AS uuid[]))"
)
# A46: true only for a live session of the installation operator.
_IS_OPERATOR = text("SELECT oaf.current_credential_is_operator()")
_INSERT_INVITATION = text(
    "INSERT INTO m01_identity.invitations "
    "(tenant_id, email, role, team_ids, token_hash, invited_by, code_hash) "
    "VALUES (oaf.current_tenant(), :email, :role, CAST(:teams AS uuid[]), :hash, :by, :code) "
    "RETURNING id, expires_at"
)
# ``expired`` comes back with the row (oaf-api#223). The state ``listInvitations`` shows is only a
# label -- an invitation is accepted or refused by ``oaf.add_membership``, which compares
# ``expires_at <= now()`` itself and raises OA002 -- but a label read from this process's clock and
# a refusal read from the database's are two answers to one question, and the pair that a caller
# sees is "pending" beside a 410. One reading, in the transaction that read the row.
_LIST_INVITATIONS = text(
    "SELECT id, email, role, team_ids, expires_at, accepted_at, revoked_at, email_id, "
    "expires_at <= now() AS expired "
    "FROM m01_identity.invitations WHERE tenant_id = oaf.current_tenant() "
    "AND (CAST(:after AS uuid) IS NULL OR id > CAST(:after AS uuid)) ORDER BY id LIMIT :n"
)
# The id of the invitation's mail (``SendResult.email_id``), written once the send returns.
_SET_INVITATION_EMAIL = text(
    "UPDATE m01_identity.invitations SET email_id = CAST(:email_id AS uuid) "
    "WHERE tenant_id = oaf.current_tenant() AND id = CAST(:id AS uuid)"
)
_REVOKE_INVITATION = text(
    "UPDATE m01_identity.invitations SET revoked_at = now() "
    "WHERE tenant_id = oaf.current_tenant() AND id = CAST(:id AS uuid) "
    "AND accepted_at IS NULL AND revoked_at IS NULL RETURNING id"
)
_ACCEPT = text("SELECT oaf.add_membership(:hash)")
_MEMBERSHIP_EVENTS = text("SELECT m01_identity.write_membership_events(CAST(:m AS uuid))")
_LIST_TEAMS = text(
    "SELECT id, name FROM m01_identity.teams WHERE tenant_id = oaf.current_tenant() "
    "AND (CAST(:after AS uuid) IS NULL OR id > CAST(:after AS uuid)) ORDER BY id LIMIT :n"
)
_GET_TEAM = text(
    "SELECT id, name FROM m01_identity.teams "
    "WHERE tenant_id = oaf.current_tenant() AND id = CAST(:id AS uuid)"
)
_CREATE_TEAM = text(
    "INSERT INTO m01_identity.teams (tenant_id, name) VALUES (oaf.current_tenant(), :name) "
    "RETURNING id, name"
)
_RENAME_TEAM = text(
    "UPDATE m01_identity.teams SET name = :name "
    "WHERE tenant_id = oaf.current_tenant() AND id = CAST(:id AS uuid) RETURNING id, name"
)
# Pending invitations stop naming a team before it goes, so an acceptance never adds a member to
# a team that is gone (A2 inserts the invitation's teams as they are).
_UNINVITE_TEAM = text(
    "UPDATE m01_identity.invitations SET team_ids = array_remove(team_ids, CAST(:id AS uuid)) "
    "WHERE tenant_id = oaf.current_tenant() AND CAST(:id AS uuid) = ANY (team_ids)"
)
_DELETE_TEAM = text(
    "DELETE FROM m01_identity.teams "
    "WHERE tenant_id = oaf.current_tenant() AND id = CAST(:id AS uuid) RETURNING id"
)
_ADD_TEAM_MEMBER = text(
    "INSERT INTO m01_identity.team_members (tenant_id, team_id, membership_id) "
    "VALUES (oaf.current_tenant(), CAST(:team AS uuid), CAST(:m AS uuid)) ON CONFLICT DO NOTHING"
)
_REMOVE_TEAM_MEMBER = text(
    "DELETE FROM m01_identity.team_members WHERE tenant_id = oaf.current_tenant() "
    "AND team_id = CAST(:team AS uuid) AND membership_id = CAST(:m AS uuid)"
)
_TEAM_MEMBERSHIPS = text(
    "SELECT membership_id FROM m01_identity.team_members "
    "WHERE tenant_id = oaf.current_tenant() AND team_id = CAST(:team AS uuid)"
)
_RESOURCE = text(
    "SELECT created_by FROM m01_identity.resources "
    "WHERE tenant_id = oaf.current_tenant() AND kind = :kind AND id = :id"
)
_SHARES = text(
    "SELECT team_id, user_id, actions FROM m01_identity.shares "
    "WHERE tenant_id = oaf.current_tenant() AND target_kind = :kind AND target_id = :id "
    "ORDER BY id"
)
_CLEAR_SHARES = text(
    "DELETE FROM m01_identity.shares "
    "WHERE tenant_id = oaf.current_tenant() AND target_kind = :kind AND target_id = :id"
)
_INSERT_SHARE = text(
    "INSERT INTO m01_identity.shares "
    "(tenant_id, target_kind, target_id, team_id, user_id, actions) "
    "VALUES (oaf.current_tenant(), :kind, :id, CAST(:team AS uuid), CAST(:user AS uuid), "
    "CAST(:actions AS text[]))"
)
_GET_POLICY = text(
    "SELECT require_two_factor FROM m01_identity.tenant_auth_policy "
    "WHERE tenant_id = oaf.current_tenant()"
)
# ``require_two_factor_since`` is when the setting was last turned **on** (oaf-api#91): the gate in
# the resolver holds only a session whose login is at or after it, so turning the setting on does
# not cut off the people already signed in. The conflict branch keeps the existing start while the
# policy is already on, so saving it again does not restart the grace and release the sessions the
# gate holds; that includes a start of NULL, which the gate reads as "since always". It asks the old
# flag, not whether a start is there, so a start left behind on a policy that was off is replaced.
# The database clock, never this process's.
_SET_POLICY = text(
    "INSERT INTO m01_identity.tenant_auth_policy "
    "(tenant_id, require_two_factor, require_two_factor_since) "
    "VALUES (oaf.current_tenant(), :v, CASE WHEN CAST(:v AS boolean) THEN now() END) "
    "ON CONFLICT (tenant_id) DO UPDATE SET require_two_factor = EXCLUDED.require_two_factor, "
    "require_two_factor_since = CASE WHEN EXCLUDED.require_two_factor "
    "THEN CASE WHEN m01_identity.tenant_auth_policy.require_two_factor "
    "THEN m01_identity.tenant_auth_policy.require_two_factor_since ELSE now() END END"
)
# createPasswordResetLink's one definer (oaf-api#232). Only the hash crosses: the raw token stays
# in this process, in one local, and is never stored, logged or passed as an argument.
_ISSUE_RESET_TOKEN = text(
    "SELECT t.email_token_id, t.user_id, t.email, t.expires_at "
    "FROM m01_identity.issue_member_reset_token(CAST(:m AS uuid), :hash) t"
)
# The expiry goes to the credential as well as to the key row: the one-argument form wrote
# ninety days to the credential whatever the row said, and the credential is the half that admits
# a request (oaf-api#16).
_MINT_KEY = text("SELECT oaf.mint_api_key(:hash, :expires)")
_LIST_KEYS = text(
    "SELECT id, name, role, created_at, expires_at, last_used_at, revoked_at "
    "FROM m01_identity.api_keys ORDER BY created_at DESC, id"
)
_UPDATE_KEY_ROLE = text(
    "UPDATE m01_identity.api_keys SET role = :role "
    "WHERE id = CAST(:id AS uuid) AND revoked_at IS NULL "
    "RETURNING id, name, role, created_at, expires_at, last_used_at, revoked_at"
)
_REVOKE_KEY = text("SELECT oaf.revoke_api_key(CAST(:id AS uuid))")
# The presenting key's name and role, which its successor inherits and A94 does not return. Read
# before the rotation, because the credential this transaction runs under is dead after it, and
# locked as A94 locks it, so a role change cannot land between the two.
_ROTATING_KEY = text(
    "SELECT name, role FROM m01_identity.api_keys WHERE id = oaf.current_credential_id() FOR UPDATE"
)
# A94 and its event in **one statement** (oaf-api#201). The tenant wall derives the tenant from the
# presenting credential, which A94 revokes; a statement reads the database as it was when it
# started, so the insert is still admitted here and would be refused in a statement of its own.
_ROTATE_KEY = text(
    "WITH rotated AS MATERIALIZED "
    "(SELECT api_key_id, credential, expires_at FROM oaf.rotate_api_key()), "
    "announced AS (INSERT INTO m01_identity.outbox (tenant_id, type, actor, payload) "
    "SELECT oaf.current_tenant(), 'identity.api_key.rotated', CAST(:actor AS jsonb), "
    "jsonb_build_object('api_key_id', 'key_' || replace(CAST(r.api_key_id AS text), '-', ''), "
    "'expires_at', r.expires_at) FROM rotated r) "
    "SELECT api_key_id, credential, expires_at FROM rotated"
)
_INSERT_KEY = text(
    "INSERT INTO m01_identity.api_keys (tenant_id, id, name, role, expires_at, created_by) "
    "VALUES (oaf.current_tenant(), CAST(:id AS uuid), :name, :role, :expires, :by)"
)

# ---------------------------------------------------------------------------------- helpers


def _sqlstate(exc: DBAPIError) -> str | None:
    return getattr(exc.orig, "sqlstate", None)


def _api_key_view(row: Any) -> ApiKeyView:
    """One ``api_keys`` row as the boundary shows it: no hash, and ``revoked`` as a boolean."""
    return ApiKeyView(
        api_key_id=api_key_id(row.id),
        name=row.name,
        role=cast(Role, row.role),
        created_at=row.created_at,
        expires_at=row.expires_at,
        last_used_at=row.last_used_at,
        revoked=row.revoked_at is not None,
    )


# The SQLSTATEs A94 and A130 raise, and nothing else becomes an ApiError: any other database error
# stays a 500 rather than turning into a plausible refusal (the shape routes_me.py uses).
#
# P0002 is A94's "the presenting key does not rotate itself". 42501 from either definer means the
# transaction holds no live key of the kind the definer needs -- which, past the kind check above,
# is a key revoked since it was resolved, including by the rotation that just replaced it. That is
# what the second rotation in the contract suite does.
_KEY_DEFINER_CODES: dict[str, str] = {
    "P0002": "auth.rotation_not_allowed",
    "42501": "auth.unauthenticated",
    "22023": "request.validation",
}


def _key_definer_error(exc: DBAPIError) -> ApiError | None:
    code = _KEY_DEFINER_CODES.get(_sqlstate(exc) or "")
    return None if code is None else err(code)


def _reset_definer_error(exc: DBAPIError) -> ApiError | None:
    """The refusal ``issue_member_reset_token`` raised, or ``None`` for anything else.

    ``None`` means the caller re-raises: a database error that is not one of this definer's own
    P0001 codes stays a 500. A handler that turned every failure into a refusal would answer
    ``auth.reset_link_not_allowed`` for a dropped connection, which reads as a decision the
    database made.
    """
    orig = exc.orig
    if getattr(orig, "sqlstate", None) != "P0001":
        return None
    code = getattr(getattr(orig, "diag", None), "message_primary", None)
    if code not in RESET_DEFINER_CODES:
        return None
    return err(code)


def _uuid(value: str, prefix: str, missing: str) -> uuid.UUID:
    """A boundary id of ``prefix`` as a UUID; a malformed one is simply not found."""
    try:
        return to_uuid(value, prefix)
    except ApiError:
        raise err(missing) from None


def _json(value: dict[str, Any]) -> str:
    import json

    return json.dumps(value, separators=(",", ":"), sort_keys=True)


def _after(params: PageParams, ctx: TenantContext) -> str | None:
    if params.cursor is None:
        return None
    position = decode_cursor(params.cursor, ctx)
    after = position.get("after")
    if not isinstance(after, str):
        raise ApiError("request.bad_cursor", status=400)
    try:
        return str(uuid.UUID(hex=after))
    except ValueError:
        raise ApiError("request.bad_cursor", status=400) from None


def _next(
    rows: Sequence[Any], params: PageParams, ctx: TenantContext, last: uuid.UUID
) -> str | None:
    return encode_cursor({"after": last.hex}, ctx) if len(rows) == params.limit else None


class Identity:
    """M1's public operations on members, invitations, teams, sharing and the auth policy."""

    def __init__(
        self,
        engine: AsyncEngine,
        tenancy: TenancyReads,
        registry: ActionRegistry,
        audit: AuditLog,
        email: InvitationMail,
        origins: RecordedOrigins,
    ) -> None:
        self._engine = engine
        self._tenancy = tenancy
        self._registry = registry
        self._audit = audit
        self._email = email
        # M17's recorded origins, for the reset link's base (``ui_link``). Required rather than
        # defaulted: a default of "no origin" would build a relative link that passes every test
        # which only looks at the fragment, and mails a member something no mail client can open.
        self._origins = origins

    # --- callers --------------------------------------------------------------------------------

    @staticmethod
    def _kinds(ctx: TenantContext, kinds: frozenset[str]) -> None:
        if ctx.credential not in kinds:
            raise err("auth.credential_kind_not_accepted")

    async def _caller(self, conn: AsyncConnection, kinds: frozenset[str]) -> _Caller:
        facts = await credential_facts(conn)
        if facts is None:
            raise err("auth.unauthenticated")
        if facts.kind not in kinds:
            raise err("auth.credential_kind_not_accepted")
        held = await standing(conn, facts)
        me = actor_id(facts)
        if held is None or me is None:
            raise err("auth.forbidden")
        return _Caller(facts, held, me)

    async def _active(self, ctx: TenantContext) -> None:
        """Every M1 write: the tenant is active, and the caller is not a restore session, which is
        admitted to the restore and reads only whatever the tenant's state (ruling R16)."""
        if (await self._tenancy.get_tenant_state(ctx)).state != "active":
            raise err("auth.forbidden")
        if ctx.credential == "session":
            async with scoped_transaction(self._engine, ctx) as conn:
                if await is_restore_session(conn):
                    raise err("auth.forbidden")

    async def _admin(
        self, ctx: TenantContext, conn: AsyncConnection, kinds: frozenset[str] = MEMBER_KINDS
    ) -> _Caller:
        caller = await self._caller(conn, kinds)
        if not at_least(caller.held.role, "admin"):
            raise err("auth.forbidden")
        return caller

    @staticmethod
    async def _event(
        conn: AsyncConnection,
        ctx: TenantContext,
        caller: _Caller,
        type_: str,
        payload: dict[str, Any],
        target: tuple[str, str],
    ) -> None:
        actor = {"kind": ctx.actor.kind, "id": ctx.actor.id}
        await conn.execute(
            _OUTBOX, {"type": type_, "actor": _json(actor), "payload": _json(payload)}
        )
        caller.events.append((type_, payload, *target))

    async def _record(self, ctx: TenantContext, caller: _Caller) -> None:
        """Audit what committed (M13 takes source and actor from ctx, ruling R5)."""
        for type_, payload, kind, target_id in caller.events:
            await self._audit.record_audit(
                ctx,
                AuditEntry(
                    tenant_id=ctx.tenant_id,
                    actor=ctx.actor,
                    source=ctx.source,
                    action=type_,
                    target_kind=kind,
                    target_id=target_id,
                    before=None,
                    after=payload,
                    at=datetime.now(UTC),
                    request_id=ctx.request_id,
                ),
            )

    @staticmethod
    async def _profiles(conn: AsyncConnection) -> list[Any]:
        return list((await conn.execute(_PROFILES)).all())

    # --- members --------------------------------------------------------------------------------

    @staticmethod
    def _member(row: Any) -> Member:
        return Member(
            membership_id=membership_id(row.membership_id),
            user_id=user_id(row.user_id),
            name=row.name,
            email=row.email,
            language=row.language,
            role=cast(Role, row.role),
        )

    async def list_members(
        self,
        ctx: TenantContext,
        params: PageParams,
        role: Role | None = None,
        team_id: str | None = None,
    ) -> Page[Member]:
        self._kinds(ctx, MEMBER_KINDS)
        after = _after(params, ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            await self._caller(conn, MEMBER_KINDS)
            rows = await self._profiles(conn)
            in_team: set[uuid.UUID] | None = None
            if team_id is not None:
                team = _uuid(team_id, "team", "auth.team_not_found")
                if (await conn.execute(_GET_TEAM, {"id": str(team)})).first() is None:
                    raise err("auth.team_not_found")
                found = await conn.execute(_TEAM_MEMBERSHIPS, {"team": str(team)})
                in_team = {r.membership_id for r in found}
        rows = [
            r
            for r in rows
            if (role is None or r.role == role)
            and (in_team is None or r.membership_id in in_team)
            and (after is None or str(r.membership_id) > after)
        ][: params.limit]
        last = rows[-1].membership_id if rows else None
        return Page[Member](
            items=[self._member(r) for r in rows],
            next_cursor=None if last is None else _next(rows, params, ctx, last),
        )

    async def update_member_role(self, ctx: TenantContext, membership: str, role: Role) -> Member:
        self._kinds(ctx, MEMBER_KINDS)
        if role not in ROLE_ORDER:
            raise err("request.validation")
        target_id = _uuid(membership, "mbr", "auth.membership_not_found")
        await self._active(ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            caller = await self._admin(ctx, conn)
            target = next(
                (r for r in await self._profiles(conn) if r.membership_id == target_id), None
            )
            if target is None:
                raise err("auth.membership_not_found")
            if not at_least(caller.held.role, role) or not at_least(caller.held.role, target.role):
                raise err("auth.role_too_high")
            try:
                old = (await conn.execute(_SET_ROLE, {"m": str(target_id), "role": role})).scalar()
            except DBAPIError as exc:
                state = _sqlstate(exc)
                code = {"55000": "auth.last_owner", "P0002": "auth.membership_not_found"}
                if state in code:
                    raise err(code[state]) from None
                raise
            if old != role:
                await self._event(
                    conn,
                    ctx,
                    caller,
                    "identity.member.role_changed",
                    {"membership_id": membership, "from_role": old, "to_role": role},
                    ("membership", membership),
                )
            updated = Member(
                membership_id=membership,
                user_id=user_id(target.user_id),
                name=target.name,
                email=target.email,
                language=target.language,
                role=role,
            )
        await self._record(ctx, caller)
        return updated

    async def remove_member(self, ctx: TenantContext, membership: str) -> None:
        self._kinds(ctx, MEMBER_KINDS)
        target_id = _uuid(membership, "mbr", "auth.membership_not_found")
        await self._active(ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            caller = await self._admin(ctx, conn)
            rows = await self._profiles(conn)
            target = next((r for r in rows if r.membership_id == target_id), None)
            if target is None:
                raise err("auth.membership_not_found")
            if target.role == "owner" and sum(r.role == "owner" for r in rows) < 2:
                raise err("auth.last_owner")
            if not at_least(caller.held.role, target.role):
                raise err("auth.role_too_high")
            try:
                removed = (await conn.execute(_REMOVE, {"m": str(target_id)})).scalar_one()
            except DBAPIError as exc:
                state = _sqlstate(exc)
                code = {"55000": "auth.last_owner", "P0002": "auth.membership_not_found"}
                if state in code:
                    raise err(code[state]) from None
                raise
            await conn.execute(_FORGET_MEMBER_TEAMS, {"m": str(target_id)})
            await conn.execute(_FORGET_MEMBER_SHARES, {"u": str(removed)})
            await self._event(
                conn,
                ctx,
                caller,
                "identity.member.removed",
                {"membership_id": membership, "user_id": user_id(removed)},
                ("membership", membership),
            )
        await self._record(ctx, caller)

    async def create_password_reset_link(
        self, ctx: TenantContext, membership: str
    ) -> ResetLinkView:
        """``createPasswordResetLink``: hand an admin a reset link for a member below them.

        **Why this is a definer and not SQL here.** ``oaf_app`` holds no privilege on
        ``m01_identity.email_tokens`` and cannot read any of the three rows the refusal turns on --
        another tenant's memberships, ``operators`` or ``two_factor``. So
        ``m01_identity.issue_member_reset_token`` makes the whole decision, and the three refusals
        it owns are refusals this process could not make for itself even if it wanted to.

        **What stays here**: the credential kind, the tenant's state and the restore-session
        refusal (``_active``, neither of which the database can see), and the admin check, which the
        definer then makes again from the credential's own subject rather than from anything this
        call claims. Every other refusal is the definer's and is translated from its P0001.

        **The raw token never leaves this frame.** It is generated here, hashed with the same digest
        ``AccountService`` stores, and only the hash is passed; the link is built from the raw value
        after the transaction has committed and is returned **only** when delivery answers
        ``not_configured``. Nothing logs it.

        **The token is marked as admin-minted** (``reset_token.py``, oaf-api#267): the definer's
        three refusals hold at mint, and ``confirmPasswordReset`` reads them again for a marked
        token before it sets any password.

        **The link is the self-service one.** ``ui_link`` builds it under the first recorded UI
        origin, the same function ``AccountService`` uses, and outside the scoped transaction,
        because M17's origins read carries no credential. The mail goes out under
        ``mail:<email_token_id>`` (M01 section 2), the id the definer returns, so a retried send of
        one token is one message and a second token is a second one.

        **One audit entry, written in the token's own transaction (oaf-api#268).** Action
        ``RESET_AUDIT_ACTION``, the caller as actor, the membership as target, and the membership
        and user ids as ``after`` -- never the token, the link or the hash. It is written on the
        connection that issued the token, the way ``updateCurrentUser`` writes its entry, so M13's
        row and the token commit together or not at all. If the write fails, by M13's refusal or
        anything else, the transaction rolls back and the call answers 503
        ``platform.unavailable``: no link exists without its entry (the rule M01 section 3 sets
        for a login), no mail goes out, and the member's older tokens, which the definer would have
        retired, are still in place. There is still no event, because M01 section 4 declares none.

        **A definer refusal is audited too** (``RESET_AUDITED_REFUSALS``): after the token's
        transaction has rolled back, one ``RESET_REFUSED_AUDIT_ACTION`` entry in the caller's own
        stream, in a transaction of its own, naming the caller, the membership id exactly as given
        and the refusal code -- never a token, link, hash or address. An unknown id and another
        tenant's are one definer answer, so they are one entry shape too and the log says no more
        than the response did. Writing it cannot change the answer: a failure is logged by type and
        the refusal is raised as it would have been. The service's own refusals before the definer
        (credential kind, a malformed id, the tenant's state, a restore session, the admin check)
        write nothing.
        """
        self._kinds(ctx, SESSION_ONLY)
        target_id = _uuid(membership, "mbr", "auth.membership_not_found")
        await self._active(ctx)
        # Marked as admin-minted, with the membership it is for, so confirmPasswordReset can read
        # the definer's three refusals again at redemption (oaf-api#267; reset_token.py).
        token = new_admin_reset_token(target_id)
        # The definer's refusal, kept so it is audited only once its transaction has rolled back.
        refused: ApiError | None = None
        try:
            async with scoped_transaction(self._engine, ctx) as conn:
                await self._admin(ctx, conn, SESSION_ONLY)
                # The recipient's own language, from the profiles read the caller is already
                # admitted to. The definer answers the address and the expiry and deliberately not
                # this: its grant on ``users`` is ``SELECT (id, email)``, and widening it for a
                # display detail would widen what the reset owner can read about every account on
                # the installation.
                stored = next(
                    (
                        r.language
                        for r in await self._profiles(conn)
                        if r.membership_id == target_id
                    ),
                    None,
                )
                language: Literal["en", "es"] = "es" if stored == "es" else "en"
                try:
                    row = (
                        await conn.execute(
                            _ISSUE_RESET_TOKEN,
                            {"m": str(target_id), "hash": bearer_hash(token)},
                        )
                    ).one()
                except DBAPIError as exc:
                    refused = _reset_definer_error(exc)
                    if refused is None:
                        raise
                    raise refused from None
                await self._audit_reset_link(conn, ctx, membership, user_id(row.user_id))
        except ApiError as exc:
            if exc is refused and exc.code in RESET_AUDITED_REFUSALS:
                await self._audit_reset_refusal(ctx, membership, exc.code)
            raise
        link = await ui_link(self._origins, RESET_LINK, token)
        if not await self._email.email_delivery_configured():
            return ResetLinkView(link=link, sent=False)
        with idempotency_key(f"mail:{row.email_token_id}"):
            result = await self._email.send_email(
                ctx, "password_reset", row.email, language, {"link": link}
            )
        sent = result.status == "queued"
        return ResetLinkView(link=None if sent else link, sent=sent)

    async def _audit_reset_link(
        self, conn: AsyncConnection, ctx: TenantContext, membership: str, target_user: str
    ) -> None:
        """``createPasswordResetLink``'s entry, on ``conn`` so it commits with the token.

        Any failure becomes 503 ``platform.unavailable`` raised inside the transaction, which rolls
        the token back. Only the exception's type is logged: an M13 refusal carries nothing secret,
        but an arbitrary exception's text is not this function's to vouch for.
        """
        published = current_connection.set(conn)
        try:
            await self._audit.record_audit(
                ctx,
                AuditEntry(
                    tenant_id=ctx.tenant_id,
                    actor=ctx.actor,
                    source=ctx.source,
                    action=RESET_AUDIT_ACTION,
                    target_kind="membership",
                    target_id=membership,
                    before=None,
                    after={"membership_id": membership, "user_id": target_user},
                    at=datetime.now(UTC),
                    request_id=ctx.request_id,
                ),
            )
        except Exception as exc:
            logger.error(
                "reset-link audit not written; the token is rolled back: %s", type(exc).__name__
            )
            raise err("platform.unavailable") from None
        finally:
            current_connection.reset(published)

    async def _audit_reset_refusal(self, ctx: TenantContext, membership: str, code: str) -> None:
        """A definer refusal's entry, in a transaction of its own: the token's has rolled back.

        Nothing about it may change the refusal the caller gets, so any failure is logged by type
        only -- an arbitrary exception's text is not this function's to vouch for -- and swallowed;
        the caller re-raises the refusal either way.
        """
        try:
            await self._audit.record_audit(
                ctx,
                AuditEntry(
                    tenant_id=ctx.tenant_id,
                    actor=ctx.actor,
                    source=ctx.source,
                    action=RESET_REFUSED_AUDIT_ACTION,
                    target_kind="membership",
                    target_id=membership,
                    before=None,
                    after={"code": code},
                    at=datetime.now(UTC),
                    request_id=ctx.request_id,
                ),
            )
        except Exception as exc:
            logger.error(
                "reset-link refusal audit not written; the refusal stands: %s", type(exc).__name__
            )

    # --- invitations ----------------------------------------------------------------------------

    async def create_invitation(
        self, ctx: TenantContext, email: str, role: Role, team_ids: Sequence[str] = ()
    ) -> InvitationView:
        self._kinds(ctx, MEMBER_KINDS)
        email = email.strip()
        if role not in ROLE_ORDER or "@" not in email or len(email) > 320:
            raise err("request.validation")
        teams = [_uuid(t, "team", "auth.team_not_found") for t in dict.fromkeys(team_ids)]
        await self._active(ctx)
        token = SecretStr(secrets.token_urlsafe(32))
        # With no email delivery the invited person can sign up but never receive the verification
        # link, so the invitation carries a one-time code they type at their first sign-in
        # (``confirmInvitationCode``). The installation operator gets the link and a code with
        # delivery on too, to pass on when the mail does not arrive. Nobody else does: the code
        # verifies an address without its mailbox.
        configured = await self._email.email_delivery_configured()
        async with scoped_transaction(self._engine, ctx) as conn:
            await self._admin(ctx, conn)
            operator = (await conn.execute(_IS_OPERATOR)).scalar_one_or_none() is True
        code = invitation_code.new_code() if operator or not configured else None
        # Hashed between the two transactions: argon2 is slow, and no connection waits on it.
        code_hash = None if code is None else await invitation_code.hash_code(code)
        async with scoped_transaction(self._engine, ctx) as conn:
            caller = await self._admin(ctx, conn)
            if not at_least(caller.held.role, role):
                raise err("auth.role_too_high")
            if any(r.email.lower() == email.lower() for r in await self._profiles(conn)):
                raise err("auth.already_member")
            if teams:
                found = (
                    await conn.execute(_TEAMS_EXIST, {"ids": [str(t) for t in teams]})
                ).scalar_one()
                if found != len(teams):
                    raise err("auth.team_not_found")
            row = (
                await conn.execute(
                    _INSERT_INVITATION,
                    {
                        "email": email,
                        "role": role,
                        "teams": [str(t) for t in teams],
                        "hash": bearer_hash(token.get_secret_value()),
                        "by": caller.actor,
                        "code": code_hash,
                    },
                )
            ).one()
            invitation = from_uuid(row.id, "inv")
            await self._event(
                conn,
                ctx,
                caller,
                "identity.invitation.created",
                {"invitation_id": invitation, "role": role},
                ("invitation", invitation),
            )
        await self._record(ctx, caller)
        # Under the UI's origin, like the reset link: a mail reader cannot open a bare path.
        link = await ui_link(self._origins, INVITATION_LINK, token.get_secret_value())
        sent = False
        if configured:
            result = await self._email.send_email(ctx, "invitation", email, "en", {"link": link})
            sent = result.status == "queued"
            if result.email_id is not None:
                await self._remember_invitation_email(ctx, row.id, result.email_id)
        return InvitationView(
            invitation_id=invitation,
            email=email,
            role=role,
            team_ids=[from_uuid(t, "team") for t in teams],
            state="pending",
            expires_at=row.expires_at,
            link=link if operator or not sent else None,
            code=code,
            sent=sent,
        )

    async def list_invitations(
        self, ctx: TenantContext, params: PageParams, state: str | None = None
    ) -> Page[InvitationView]:
        self._kinds(ctx, MEMBER_KINDS)
        after = _after(params, ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            await self._admin(ctx, conn)
            rows = (
                await conn.execute(_LIST_INVITATIONS, {"after": after, "n": params.limit})
            ).all()
        items = []
        # Ask M13 once for the whole page which pending invitations' mail was given up on.
        pending_mail = [
            from_uuid(r.email_id, EMAIL_ID_PREFIX)
            for r in rows
            if r.email_id is not None
            and r.accepted_at is None
            and r.revoked_at is None
            and not r.expired
        ]
        undelivered = (
            await self._email.undelivered_emails(ctx, pending_mail) if pending_mail else {}
        )
        for r in rows:
            current: Literal["pending", "accepted", "revoked", "expired"] = (
                "accepted"
                if r.accepted_at is not None
                else "revoked"
                if r.revoked_at is not None
                else "expired"
                if r.expired
                else "pending"
            )
            if state is not None and current != state:
                continue
            items.append(
                InvitationView(
                    invitation_id=from_uuid(r.id, "inv"),
                    email=r.email,
                    role=r.role,
                    team_ids=[from_uuid(t, "team") for t in r.team_ids],
                    state=current,
                    expires_at=r.expires_at,
                    delivery_error=None
                    if r.email_id is None or current != "pending"
                    else undelivered.get(from_uuid(r.email_id, EMAIL_ID_PREFIX)),
                )
            )
        last = rows[-1].id if rows else None
        return Page[InvitationView](
            items=items, next_cursor=None if last is None else _next(rows, params, ctx, last)
        )

    async def _remember_invitation_email(
        self, ctx: TenantContext, invitation: uuid.UUID, email_id: str
    ) -> None:
        """Store the invitation mail's id, so ``listInvitations`` can say if it never left.

        After the send, in its own transaction, because M1 closes its transaction before it asks
        for mail. The invitation and its mail already exist by now, so a failure here is logged
        and not raised: refusing the call would tell the admin the invite failed when it did not,
        and the only loss is that this one invitation cannot be marked undelivered.
        """
        try:
            email_uuid = to_uuid(email_id, EMAIL_ID_PREFIX)
            async with scoped_transaction(self._engine, ctx) as conn:
                await conn.execute(
                    _SET_INVITATION_EMAIL, {"email_id": str(email_uuid), "id": str(invitation)}
                )
        except Exception as exc:  # noqa: BLE001 - see the docstring
            logger.error("invitation mail id not stored: %s", type(exc).__name__)

    async def revoke_invitation(self, ctx: TenantContext, invitation: str) -> None:
        self._kinds(ctx, MEMBER_KINDS)
        target = _uuid(invitation, "inv", "auth.invitation_invalid")
        await self._active(ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            caller = await self._admin(ctx, conn)
            if (await conn.execute(_REVOKE_INVITATION, {"id": str(target)})).first() is None:
                raise err("auth.invitation_invalid")
            await self._event(
                conn,
                ctx,
                caller,
                "identity.invitation.revoked",
                {"invitation_id": invitation},
                ("invitation", invitation),
            )
        await self._record(ctx, caller)

    async def accept_invitation(self, ctx: TenantContext, token: SecretStr) -> str:
        """Under the invitee's own session (A2): the invitation row names the tenant, the role and
        the teams; this call names none of them. The inviting tenant's
        ``identity.invitation.accepted`` and ``identity.member.added`` are written in the same
        transaction by ``m01_identity.write_membership_events`` (A110), which accepts only the
        membership this transaction created."""
        self._kinds(ctx, SESSION_ONLY)
        # Under a session of a deleted workspace -- its owners' restore sessions -- nothing but the
        # restore and reads is admitted (ruling R16), and accepting creates a membership.
        if (await self._tenancy.get_tenant_state(ctx)).state == "deleted":
            raise err("tenant.deleted")
        value = token.get_secret_value()
        if not value or len(value) > 512:
            raise err("auth.invitation_invalid")
        async with scoped_transaction(self._engine, ctx) as conn:
            if await is_restore_session(conn):  # after its restore, still not admitted to this
                raise err("auth.forbidden")
            try:
                new = (await conn.execute(_ACCEPT, {"hash": bearer_hash(value)})).scalar_one()
            except DBAPIError as exc:
                code = {
                    "OA001": "auth.invitation_invalid",
                    "OA002": "auth.invitation_expired",
                    "OA003": "auth.invitation_email_mismatch",
                    "OA004": "auth.already_member",
                    "OA005": "auth.credential_kind_not_accepted",
                    "23505": "auth.already_member",  # a concurrent acceptance won the race
                }.get(_sqlstate(exc) or "")
                if code is None:
                    raise
                raise err(code) from None
            await conn.execute(_MEMBERSHIP_EVENTS, {"m": str(new)})
        return membership_id(new)

    # --- teams ----------------------------------------------------------------------------------

    async def list_teams(self, ctx: TenantContext, params: PageParams) -> Page[Team]:
        self._kinds(ctx, MEMBER_KINDS)
        after = _after(params, ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            await self._caller(conn, MEMBER_KINDS)
            rows = (await conn.execute(_LIST_TEAMS, {"after": after, "n": params.limit})).all()
        last = rows[-1].id if rows else None
        return Page[Team](
            items=[Team(team_id=from_uuid(r.id, "team"), name=r.name) for r in rows],
            next_cursor=None if last is None else _next(rows, params, ctx, last),
        )

    async def get_team(self, ctx: TenantContext, team: str) -> Team:
        self._kinds(ctx, MEMBER_KINDS)
        target = _uuid(team, "team", "auth.team_not_found")
        async with scoped_transaction(self._engine, ctx) as conn:
            await self._caller(conn, MEMBER_KINDS)
            row = (await conn.execute(_GET_TEAM, {"id": str(target)})).first()
        if row is None:
            raise err("auth.team_not_found")
        return Team(team_id=team, name=row.name)

    @staticmethod
    def _team_name(name: str) -> str:
        name = name.strip()
        if not name or len(name) > 200:
            raise err("request.validation")
        return name

    async def create_team(self, ctx: TenantContext, name: str) -> Team:
        self._kinds(ctx, MEMBER_KINDS)
        name = self._team_name(name)
        await self._active(ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            caller = await self._admin(ctx, conn)
            try:
                row = (await conn.execute(_CREATE_TEAM, {"name": name})).one()
            except DBAPIError as exc:
                if _sqlstate(exc) == "23505":
                    raise err("auth.team_name_taken") from None
                raise
            team = from_uuid(row.id, "team")
            await self._event(
                conn, ctx, caller, "identity.team.created", {"team_id": team}, ("team", team)
            )
        await self._record(ctx, caller)
        return Team(team_id=team, name=row.name)

    async def update_team(self, ctx: TenantContext, team: str, name: str) -> Team:
        self._kinds(ctx, MEMBER_KINDS)
        target = _uuid(team, "team", "auth.team_not_found")
        name = self._team_name(name)
        await self._active(ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            caller = await self._admin(ctx, conn)
            try:
                row = (await conn.execute(_RENAME_TEAM, {"id": str(target), "name": name})).first()
            except DBAPIError as exc:
                if _sqlstate(exc) == "23505":
                    raise err("auth.team_name_taken") from None
                raise
            if row is None:
                raise err("auth.team_not_found")
            await self._event(
                conn, ctx, caller, "identity.team.updated", {"team_id": team}, ("team", team)
            )
        await self._record(ctx, caller)
        return Team(team_id=team, name=row.name)

    async def delete_team(self, ctx: TenantContext, team: str) -> None:
        self._kinds(ctx, MEMBER_KINDS)
        target = _uuid(team, "team", "auth.team_not_found")
        await self._active(ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            caller = await self._admin(ctx, conn)
            await conn.execute(_UNINVITE_TEAM, {"id": str(target)})
            # Its team members and shares go with it (foreign keys, ON DELETE CASCADE).
            if (await conn.execute(_DELETE_TEAM, {"id": str(target)})).first() is None:
                raise err("auth.team_not_found")
            await self._event(
                conn, ctx, caller, "identity.team.deleted", {"team_id": team}, ("team", team)
            )
        await self._record(ctx, caller)

    async def _team_and_member(
        self, conn: AsyncConnection, team: str, membership: str
    ) -> tuple[uuid.UUID, uuid.UUID]:
        team_uuid = _uuid(team, "team", "auth.team_not_found")
        member_uuid = _uuid(membership, "mbr", "auth.membership_not_found")
        if (await conn.execute(_GET_TEAM, {"id": str(team_uuid)})).first() is None:
            raise err("auth.team_not_found")
        if not any(r.membership_id == member_uuid for r in await self._profiles(conn)):
            raise err("auth.membership_not_found")
        return team_uuid, member_uuid

    async def add_team_member(self, ctx: TenantContext, team: str, membership: str) -> None:
        self._kinds(ctx, MEMBER_KINDS)
        await self._active(ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            caller = await self._admin(ctx, conn)
            t, m = await self._team_and_member(conn, team, membership)
            await conn.execute(_ADD_TEAM_MEMBER, {"team": str(t), "m": str(m)})
            await self._event(
                conn, ctx, caller, "identity.team.updated", {"team_id": team}, ("team", team)
            )
        await self._record(ctx, caller)

    async def remove_team_member(self, ctx: TenantContext, team: str, membership: str) -> None:
        self._kinds(ctx, MEMBER_KINDS)
        await self._active(ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            caller = await self._admin(ctx, conn)
            t, m = await self._team_and_member(conn, team, membership)
            await conn.execute(_REMOVE_TEAM_MEMBER, {"team": str(t), "m": str(m)})
            await self._event(
                conn, ctx, caller, "identity.team.updated", {"team_id": team}, ("team", team)
            )
        await self._record(ctx, caller)

    # --- sharing --------------------------------------------------------------------------------

    @staticmethod
    def _ref(kind: str, target_id: str) -> TargetRef:
        if not kind or len(kind) > 40 or not target_id or len(target_id) > 80:
            raise err("auth.resource_not_found")
        return TargetRef(kind=kind, id=target_id)

    async def _access(self, conn: AsyncConnection, ref: TargetRef) -> ResourceAccess:
        creator = (await conn.execute(_RESOURCE, {"kind": ref.kind, "id": ref.id})).scalar()
        if creator is None:
            raise err("auth.resource_not_found")
        shares = (await conn.execute(_SHARES, {"kind": ref.kind, "id": ref.id})).all()
        return ResourceAccess(
            created_by=creator,
            shares=[
                ShareView(
                    team_id=None if s.team_id is None else from_uuid(s.team_id, "team"),
                    user_id=None if s.user_id is None else user_id(s.user_id),
                    actions=list(s.actions),
                )
                for s in shares
            ],
        )

    async def get_resource_access(
        self, ctx: TenantContext, kind: str, target_id: str
    ) -> ResourceAccess:
        """The creator and an admin or owner see who else has access; nobody else learns it
        exists."""
        self._kinds(ctx, MEMBER_KINDS)
        ref = self._ref(kind, target_id)
        async with scoped_transaction(self._engine, ctx) as conn:
            caller = await self._caller(conn, MEMBER_KINDS)
            access = await self._access(conn, ref)
        if access.created_by != caller.actor and not at_least(caller.held.role, "admin"):
            raise err("auth.resource_not_found")
        return access

    async def set_resource_access(
        self, ctx: TenantContext, kind: str, target_id: str, shares: Sequence[ShareView]
    ) -> ResourceAccess:
        """Replaces the shares. Each names a team or a member of this tenant, never both, and only
        actions the target's own kind declares shareable."""
        self._kinds(ctx, MEMBER_KINDS)
        ref = self._ref(kind, target_id)
        wanted: list[tuple[uuid.UUID | None, uuid.UUID | None, list[str]]] = []
        for share in shares:
            if (share.team_id is None) == (share.user_id is None) or not share.actions:
                raise err("request.validation")
            for action in share.actions:
                spec = self._registry.get(action)
                if spec is None or not spec.shareable or not action.startswith(f"{kind}."):
                    raise err("auth.action_not_shareable")
            team = (
                None
                if share.team_id is None
                else _uuid(share.team_id, "team", "auth.team_not_found")
            )
            user = (
                None
                if share.user_id is None
                else _uuid(share.user_id, "usr", "auth.membership_not_found")
            )
            wanted.append((team, user, sorted(set(share.actions))))
        await self._active(ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            caller = await self._caller(conn, MEMBER_KINDS)
            access = await self._access(conn, ref)
            if access.created_by != caller.actor and not at_least(caller.held.role, "admin"):
                raise err("auth.resource_not_found")
            members = {r.user_id for r in await self._profiles(conn)}
            for team, user, _ in wanted:
                if user is not None and user not in members:
                    raise err("auth.membership_not_found")
                if (
                    team is not None
                    and (await conn.execute(_GET_TEAM, {"id": str(team)})).first() is None
                ):
                    raise err("auth.team_not_found")
            await conn.execute(_CLEAR_SHARES, {"kind": ref.kind, "id": ref.id})
            for team, user, actions in wanted:
                await conn.execute(
                    _INSERT_SHARE,
                    {
                        "kind": ref.kind,
                        "id": ref.id,
                        "team": None if team is None else str(team),
                        "user": None if user is None else str(user),
                        "actions": actions,
                    },
                )
            await self._event(
                conn,
                ctx,
                caller,
                "identity.share.changed",
                {"target_kind": ref.kind, "target_id": ref.id},
                (ref.kind, ref.id),
            )
            result = await self._access(conn, ref)
        await self._record(ctx, caller)
        return result

    # --- roles and the auth policy --------------------------------------------------------------

    def list_roles(self, ctx: TenantContext) -> list[RoleView]:
        self._kinds(ctx, MEMBER_KINDS)
        specs = self._registry.all()
        return [
            RoleView(role=role, actions=[s.name for s in specs if at_least(role, s.min_role)])
            for role in ROLE_ORDER
        ]

    async def get_auth_policy(self, ctx: TenantContext) -> AuthPolicy:
        self._kinds(ctx, MEMBER_KINDS)
        async with scoped_transaction(self._engine, ctx) as conn:
            await self._admin(ctx, conn)
            value = (await conn.execute(_GET_POLICY)).scalar()
        return AuthPolicy(require_two_factor=bool(value))

    async def update_auth_policy(self, ctx: TenantContext, require_two_factor: bool) -> AuthPolicy:
        self._kinds(ctx, SESSION_ONLY)
        await self._active(ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            caller = await self._caller(conn, SESSION_ONLY)
            if caller.held.role != "owner":
                raise err("auth.forbidden")
            await conn.execute(_SET_POLICY, {"v": require_two_factor})
        return AuthPolicy(require_two_factor=require_two_factor)

    # --- API keys (the permission rule only; Task 22 owns the key operations) ------------------

    def refuse_unless_minting_kind(self, ctx: TenantContext) -> None:
        """``createApiKey``'s credential-kind check, on its own so a route can make it the **first**
        thing that happens.

        ``test_disallowed_credential_kind_refused_before_any_data_query`` asserts that a credential
        kind which may not mint costs no data query at all. A required request body would be
        validated by the framework before the handler ran, so a ``run``, ``job`` or ``delegation``
        bearer with no body would be answered ``request.validation`` -- the wrong code, and it would
        hide the right one behind a 422 that never reaches this service.
        """
        self._kinds(ctx, SESSION_ONLY)

    async def issue_approval_link(
        self,
        ctx: TenantContext,
        pending_action_id: str,
        recipient_user_id: str,
        expires_at: datetime,
    ) -> SecretStr:
        """Refused to every caller (P4S-37, oaf-api#62): a caller that got the credential back
        could mint an admin's link for itself and answer as that admin. Only M13's in-process
        handle mints one (``approval_links.approval_link_issuer``), inside
        ``notify_pending_action``, and the credential goes straight into the delivery."""
        raise err("auth.forbidden")

    async def create_api_key(
        self, ctx: TenantContext, name: str, role: Role, expires_at: datetime | None
    ) -> ApiKeyCreated:
        """A session's admin mints a key of at most its own role (ADR 0014: only a session).

        **The expiry window is the database's** (oaf-api#223, ruled on oaf-api#170).
        ``oaf.mint_api_key`` refuses an expiry outside ``(now(), now() + interval '1 year']`` with
        22023, which ``_key_definer_error`` reads back as ``request.validation`` -- the same code
        this method used to answer from its own clock. Nothing is lost by not checking first: the
        refusal is raised before the credential row exists, inside this transaction, so a refused
        request writes nothing and audits nothing. What is gained is that the key's life is
        measured against the clock the rows are stamped by, rather than against whichever replica
        happened to serve the request.

        Only ``request.validation`` moves: an expiry of ``None`` is still ``auth.expiry_required``
        and an unknown role is still refused here, neither of which needs a clock. The order a
        request with two faults is answered in does shift -- a suspended tenant or a role above the
        caller's is now reported before a bad expiry, because the expiry is judged where it is
        enforced.
        """
        self._kinds(ctx, SESSION_ONLY)
        if expires_at is None:
            raise err("auth.expiry_required")
        if role not in ROLE_ORDER:
            raise err("request.validation")
        await self._active(ctx)
        # The tenant part is the minting session's tenant; oaf.mint_api_key puts the row in the
        # session's derived tenant, so a value whose part disagreed would never resolve.
        value = new_value("api_key", ctx.tenant_id)
        async with scoped_transaction(self._engine, ctx) as conn:
            caller = await self._admin(ctx, conn, SESSION_ONLY)
            if not at_least(caller.held.role, role):
                raise err("auth.role_too_high")
            try:
                key = (
                    await conn.execute(
                        _MINT_KEY,
                        {"hash": bearer_hash(value.get_secret_value()), "expires": expires_at},
                    )
                ).scalar_one()
            except DBAPIError as exc:
                raise _key_definer_error(exc) or exc from exc
            await conn.execute(
                _INSERT_KEY,
                {
                    "id": str(key),
                    "name": name,
                    "role": role,
                    "expires": expires_at,
                    "by": caller.actor,
                },
            )
            key_id = api_key_id(key)
            await self._event(
                conn,
                ctx,
                caller,
                "identity.api_key.created",
                {"api_key_id": key_id, "role": role, "expires_at": expires_at.isoformat()},
                ("api_key", key_id),
            )
        await self._record(ctx, caller)
        return ApiKeyCreated(
            api_key_id=key_id, name=name, role=role, expires_at=expires_at, value=value
        )

    async def list_api_keys(self, ctx: TenantContext) -> list[ApiKeyView]:
        """Every key of the caller's own tenant, revoked ones included (M01 section 3).

        A session or an API key, admin or above, as ``updateApiKey`` and ``revokeApiKey`` are: an
        API key that may revoke its siblings has to be able to see them, which is what
        ``test_api_key_can_revoke_and_list_but_not_create_keys`` asserts. Only ``createApiKey`` is
        narrower, and the narrowing is the credential kind rather than the role (ADR 0014: only a
        session mints).

        The tenant is never an argument. ``scoped_transaction`` sets the scope and ``tenant_wall``
        confines the read, so this ``SELECT`` carries no tenant predicate of its own.
        """
        self._kinds(ctx, MEMBER_KINDS)
        async with scoped_transaction(self._engine, ctx) as conn:
            await self._admin(ctx, conn, MEMBER_KINDS)
            rows = (await conn.execute(_LIST_KEYS)).all()
        return [_api_key_view(r) for r in rows]

    async def update_api_key(self, ctx: TenantContext, api_key_id: str, role: Role) -> ApiKeyView:
        """Change a key's role. Nothing else about a key is mutable (M01 section 3).

        **Never above the caller's own role**, as ``createApiKey``: an admin cannot raise a key to
        owner and then present it. A revoked key is not updated -- it is
        ``auth.api_key_not_found``, the same one answer ``revokeApiKey`` gives, so a revoked key and
        an absent one stay indistinguishable.

        The lowered role applies at once: nothing caches a role. The admission cache holds the
        kind, the actor and the source and **no authority at all**, and every permission check
        reads the role again inside its own transaction (Review Focus 2).
        """
        self._kinds(ctx, MEMBER_KINDS)
        if role not in ROLE_ORDER:
            raise err("request.validation")
        key_uuid = names_nothing(api_key_id, "key", "auth.api_key_not_found")
        await self._active(ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            caller = await self._admin(ctx, conn, MEMBER_KINDS)
            if not at_least(caller.held.role, role):
                raise err("auth.role_too_high")
            row = (
                await conn.execute(_UPDATE_KEY_ROLE, {"id": str(key_uuid), "role": role})
            ).first()
            if row is None:
                raise err("auth.api_key_not_found")
            await self._event(
                conn,
                ctx,
                caller,
                "identity.api_key.role_changed",
                {"api_key_id": api_key_id, "role": role},
                ("api_key", api_key_id),
            )
        await self._record(ctx, caller)
        return _api_key_view(row)

    async def revoke_api_key(self, ctx: TenantContext, api_key_id: str) -> None:
        """Revoke a key and its credential together, through A130 (M01 section 3).

        **One 404 for unknown, already revoked and another tenant's key.** A130 returns ``false``
        for all three rather than raising, because its owner is ``NOBYPASSRLS`` and ``tenant_wall``
        makes another tenant's key invisible to it -- so the definer cannot tell those cases apart
        either, and nothing here has to pretend it can.

        ``auth.forbidden`` is a different answer and is raised: a caller below admin should learn
        that it may not revoke, rather than be told the key does not exist.
        """
        self._kinds(ctx, MEMBER_KINDS)
        key_uuid = names_nothing(api_key_id, "key", "auth.api_key_not_found")
        await self._active(ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            caller = await self._admin(ctx, conn, MEMBER_KINDS)
            try:
                revoked = (await conn.execute(_REVOKE_KEY, {"id": str(key_uuid)})).scalar_one()
            except DBAPIError as exc:
                raise _key_definer_error(exc) or exc from exc
            if not revoked:
                raise err("auth.api_key_not_found")
            await self._event(
                conn,
                ctx,
                caller,
                "identity.api_key.revoked",
                {"api_key_id": api_key_id},
                ("api_key", api_key_id),
            )
        await self._record(ctx, caller)

    async def rotate_current_api_key(self, ctx: TenantContext) -> ApiKeyCreated:
        """The presenting key replaces itself, through A94 (ruling R34).

        **The key being rotated is never an argument**: A94 takes it from the live credential of
        this transaction, so no caller can rotate a key it does not hold. It must be
        ``self_rotating`` -- an ordinary key is ``auth.rotation_not_allowed`` -- and the successor
        inherits the name, role, scope and rate limit, expiring at
        ``least(now() + the original lifetime, now() + 1 year)`` (ruling R39).

        ``api_key`` only. A session has ``createApiKey``; rotation exists for a buyer's no-human
        key, which has no session to mint with.

        **Nothing after A94 may use this transaction's credential**, which A94 has just revoked
        (oaf-api#201): the name and role are read before it and the event is written in its own
        statement. The audit entry is written before the commit, on its own connection, where the
        old key is still live. Not after, as the other operations do: this caller has no other
        credential, so a failed entry must undo the rotation rather than lose the new key.
        """
        self._kinds(ctx, KEY_ONLY)
        await self._active(ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            caller = await self._caller(conn, KEY_ONLY)
            inherited = (await conn.execute(_ROTATING_KEY)).first()
            if inherited is None:
                raise err("auth.unauthenticated")
            actor = {"kind": ctx.actor.kind, "id": ctx.actor.id}
            try:
                row = (await conn.execute(_ROTATE_KEY, {"actor": _json(actor)})).one()
            except DBAPIError as exc:
                raise _key_definer_error(exc) or exc from exc
            key_id = api_key_id(row.api_key_id)
            payload = {"api_key_id": key_id, "expires_at": row.expires_at.isoformat()}
            caller.events.append(("identity.api_key.rotated", payload, "api_key", key_id))
            await self._record(ctx, caller)
        return ApiKeyCreated(
            api_key_id=key_id,
            name=inherited.name,
            role=cast(Role, inherited.role),
            expires_at=row.expires_at,
            value=SecretStr(row.credential),
        )
