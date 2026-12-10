# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M2's ``PublisherAccess`` and ``SupportGrants`` over Postgres (contract M02 section 2).

oaf-api#138.

A publisher's access to one of its buyers is the tenant wall's riskiest crossing, so almost nothing
is decided here. Every write is one of oaf-api#126's definers (A67-A70) or M1's minting wrappers,
each of which takes the buyer from an authority row and checks the caller's credential kind first;
oaf-api#138's migrations add the reads this module needs and nothing that writes.

**Credential kinds are refused here before any read** (``auth.credential_kind_not_accepted``),
which is the app-layer half of two rules the definers also hold (M02 OQ 4 and C61): a
``delegation`` never reaches a grant operation, so a publisher acting in its buyer cannot approve
its own grant, and a support-grant delegation is read-only in phase 1 -- every write this module
offers refuses it. ``may_publisher`` and ``delegation_actions`` are reads and admit it.

**Order of the checks, and why.** Kind, then the caller's own suspension (``tenant.suspended``,
section 3's blanket rule), then M1's ``authorize`` on the operation's action, then the definer.
The suspension comes before ``authorize`` because ``authorize`` refuses every write in a suspended
tenant with ``auth.forbidden``, which would hide the code the contract names.

**What is not here, and why.**

* ``record_installation_access`` answers 503: installations are phase 5 (A29, M14; coordinator
  ruling S2 on oaf-api#138), and no definer may write ``oaf.installations`` in phase 1.
* ``end_installation_access`` revokes every outstanding delegation of the installation at once
  (``M01.revoke_delegations``) and records it, and does **not** remove the installation: there is
  no phase 1 definer for that (S2), so a later ``issue_delegation_token`` for it is not refused.
  The suite's ``test_installation_access_ends_at_uninstall`` is deselected by name for that half.
* The request email is not sent by ``request``. Ruled 2026-11-01 (M02 section 4): the publisher's
  request never reads the buyer's members; ``tenancy.support_grant.requested`` is written into the
  buyer's stream by A67, and its consumer, a ``job`` bound to the buyer, sends the mail. That
  consumer is ``SupportGrantRequestMail`` below; the module event worker runs it as M13's job
  (``events.dispatch``).
"""

from collections.abc import Callable, Sequence
from datetime import datetime, timedelta
from typing import Any, Literal, Protocol, get_args
from uuid import UUID

from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import MemberContact
from oaf_kernel.contracts.m02_tenancy import (
    DelegationToken,
    PublisherAction,
    PublisherDecision,
    SupportAction,
    SupportGrant,
    TenantRef,
    TenantState,
)
from oaf_kernel.contracts.m13_observability import SendResult
from oaf_kernel.db import scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, new_id, to_uuid
from oaf_kernel.internal import current_connection
from oaf_kernel.pagination import Page, PageParams
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

# The codes the support-grant definers raise and this module answers, with section 5's statuses.
# Merged into the service's DEFINER_CODES, which is the one allowlist a definer's text passes.
ACCESS_CODES: dict[str, int] = {
    "tenant.grant_not_found": 404,
    "tenant.grant_invalid_state": 409,
    "tenant.grant_duration_too_long": 400,
    "tenant.grant_not_active": 403,
    "tenant.no_access": 403,
    "tenant.action_not_allowed": 403,
    "tenant.installation_not_allowed": 403,
}

# The actions an installation delegation may carry (A70's installation form) and a grant may hold.
INSTALLATION_ACTIONS = frozenset(
    {"installation.manage", "installation.settings.publisher_managed", "installation.data.read"}
)
SUPPORT_ACTIONS: frozenset[str] = frozenset(get_args(SupportAction))
# The publisher's own-tenant actions on its buyers, answered on the parent link.
BUYER_ACTIONS = frozenset(
    {"buyer.create", "buyer.suspend", "buyer.reactivate", "buyer.delete", "buyer.health.read"}
)
# What the M1 wrapper is told; the definers decide the expiry and cannot be lengthened by it.
DELEGATION_LIFETIME = timedelta(minutes=15)

GRANT_KINDS = frozenset({"session", "api_key"})
DECIDE_KINDS = frozenset({"session"})
DECISION_KINDS = frozenset({"session", "api_key", "delegation"})

_GRANT_FIELDS = "id, buyer_id, actions, reason, state, requested_at, duration, expires_at"
_REQUEST = text(
    f"SELECT {_GRANT_FIELDS} FROM m02_tenancy.request_support_grant("
    "    :buyer, CAST(:actions AS text[]), :duration, :reason)"
)
_LIST_REQUESTED = text(
    f"SELECT {_GRANT_FIELDS} FROM m02_tenancy.list_requested_support_grants(:limit, :after)"
)
_SET_STATE = text(
    f"SELECT {_GRANT_FIELDS} FROM m02_tenancy.set_support_grant_state(:grant, :state)"
)
# The buyer's own grants, behind NO_DELEGATION_WALL: the policy is the tenant filter. An approved
# grant past its time reads as expired, as A68 and A69 report it.
_LIST_OWN = text(
    "SELECT * FROM ("
    "  SELECT g.id, NULL::uuid AS buyer_id, g.actions, g.reason,"
    "         CASE WHEN g.state = 'approved' AND g.expires_at <= now() THEN 'expired'"
    "              ELSE g.state END AS state,"
    "         g.requested_at, g.duration, g.expires_at"
    "    FROM m02_tenancy.support_grants g"
    "   WHERE (CAST(:after AS uuid) IS NULL OR g.id > CAST(:after AS uuid))"
    ") s WHERE (CAST(:state AS text) IS NULL OR s.state = CAST(:state AS text))"
    " ORDER BY s.id LIMIT :limit"
)
_OWN_NAME = text("SELECT name FROM m02_tenancy.tenants")
_PARENT_NAME = text("SELECT m02_tenancy.parent_workspace_name()")
_DELEGATION_BUYER = text(
    "SELECT buyer_id, active FROM m02_tenancy.delegation_buyer("
    "    CAST(:installation AS uuid), CAST(:grant AS uuid))"
)
_RECORD = text(
    "SELECT m02_tenancy.record_delegation(:delegation, CAST(:installation AS uuid), "
    "CAST(:grant AS uuid), CAST(:actions AS text[]), :credential)"
)
_DELEGATION_ACTIONS = text("SELECT oaf.current_delegation_actions()")
_DELEGATION_FACTS = text(
    "SELECT oaf.current_delegation_actions() AS actions, "
    "oaf.current_installations() AS installations, oaf.current_support_grants() AS grants"
)
# A definer cap the paging has to know about (A68 clamps its LIMIT to 200, as A58 does).
_DEFINER_PAGE_CAP = 200

GrantState = Literal["requested", "approved", "rejected", "revoked", "expired"]


class DelegationCredentials(Protocol):
    """What this module uses of M1's credential wrappers (contract M01), in M2's transaction."""

    def delegation_value(self, buyer_id: str) -> tuple[SecretStr, str]:
        """A fresh delegation value for ``buyer_id`` and its hash."""
        ...

    async def mint_delegation_credential(
        self,
        ctx: TenantContext,
        token_hash: str,
        installation_id: str | None,
        support_grant_id: str | None,
        expires_at: datetime,
        *,
        conn: AsyncConnection | None = None,
    ) -> None: ...

    async def mint_install_delegation(
        self,
        ctx: TenantContext,
        token_hash: str,
        buyer_id: str,
        expires_at: datetime,
        *,
        conn: AsyncConnection | None = None,
    ) -> str: ...

    async def revoke_delegations(
        self,
        ctx: TenantContext,
        *,
        installation_id: str | None = None,
        support_grant_id: str | None = None,
        conn: AsyncConnection | None = None,
    ) -> None: ...


class Authorizer(Protocol):
    """M1's ``authorize``."""

    async def authorize(self, ctx: TenantContext, action: str) -> None: ...


class MembersWithRole(Protocol):
    """M1's ``list_members_with_role`` (M02 *Depends on*)."""

    async def list_members_with_role(
        self, ctx: TenantContext, roles: list[Literal["owner", "admin"]]
    ) -> Sequence[MemberContact]: ...


class SendsEmail(Protocol):
    """M13's ``send_email``."""

    async def send_email(
        self,
        ctx: TenantContext,
        template: Literal["support_grant_requested"],
        to: str,
        language: Literal["en", "es"],
        params: dict[str, str],
    ) -> SendResult: ...


def _kind(ctx: TenantContext, kinds: frozenset[str]) -> None:
    if ctx.credential not in kinds:
        raise ApiError("auth.credential_kind_not_accepted", status=403)


def _id(value: str, prefix: str, code: str) -> UUID:
    """An id a definer will look up; anything that is not one answers ``code``, the same as a
    well-formed id naming nothing, so a malformed id tells the caller nothing more."""
    try:
        return to_uuid(value, prefix)
    except (ApiError, ValueError):
        raise ApiError(code, status=ACCESS_CODES.get(code, 403)) from None


def _cursor(params: PageParams) -> str | None:
    if params.cursor is None:
        return None
    try:
        return str(UUID(params.cursor))
    except ValueError:
        raise ApiError("request.bad_cursor", status=400) from None


def _grant(row: Any, publisher_name: str, buyer_id: str | None) -> SupportGrant:
    return SupportGrant(
        id=from_uuid(row.id, "sgr"),
        publisher_name=publisher_name,
        buyer_id=buyer_id,
        actions=frozenset(row.actions),
        reason=row.reason,
        state=row.state,
        requested_at=row.requested_at,
        duration_hours=int(row.duration.total_seconds() // 3600),
        expires_at=row.expires_at,
    )


def _page(rows: list[Any], params: PageParams, of: Callable[[Any], SupportGrant]) -> Page[Any]:
    more = len(rows) > params.limit
    if not more and len(rows) == params.limit and params.limit >= _DEFINER_PAGE_CAP:
        more = True
    rows = rows[: params.limit]
    return Page(
        items=[of(r) for r in rows],
        next_cursor=str(rows[-1].id) if more and rows else None,
    )


class PublisherAccessMixin:
    """``PublisherAccess`` and ``SupportGrants``, mixed into ``PostgresTenancy``.

    The attributes and the three methods below the attributes are the service's own; they are
    declared here so this class reads on its own.
    """

    _engine: AsyncEngine
    _credentials: Any
    _audit: Any
    _authorizer: Authorizer | None
    _clock: Callable[[], datetime]

    async def get_tenant_state(self, ctx: TenantContext) -> TenantState:
        raise NotImplementedError

    async def _refuse_if_suspended(self, ctx: TenantContext) -> None:
        raise NotImplementedError

    def _refusal(self, exc: DBAPIError) -> Exception:
        raise NotImplementedError

    def use_authorizer(self, authorizer: Authorizer) -> None:
        """M1's ``authorize``, attached after construction: it is built over this service."""
        self._authorizer = authorizer

    async def _authorize(self, ctx: TenantContext, action: str) -> None:
        if self._authorizer is None:
            raise ApiError("platform.unavailable", status=503)
        await self._authorizer.authorize(ctx, action)

    def _delegations(self) -> DelegationCredentials:
        if self._credentials is None:
            raise ApiError("platform.unavailable", status=503)
        return self._credentials  # type: ignore[no-any-return]

    async def _record(
        self,
        conn: AsyncConnection | None,
        ctx: TenantContext,
        action: str,
        target_kind: str,
        target_id: str,
        after: dict[str, Any] | None,
    ) -> None:
        """One entry in ``ctx``'s own tenant log, on ``conn`` when one is given (so it commits or
        rolls back with the change), published for this call alone."""
        if self._audit is None:
            raise ApiError("platform.unavailable", status=503)
        entry = AuditEntry(
            tenant_id=ctx.tenant_id,
            actor=ctx.actor,
            source=ctx.source,
            action=action,
            target_kind=target_kind,
            target_id=target_id,
            before=None,
            after=after,
            at=self._clock(),
            request_id=ctx.request_id,
        )
        if conn is None:
            await self._audit.record_audit(ctx, entry)
            return
        published = current_connection.set(conn)
        try:
            await self._audit.record_audit(ctx, entry)
        finally:
            current_connection.reset(published)

    async def _grant_call(
        self, conn: AsyncConnection, statement: Any, params: dict[str, Any]
    ) -> Any:
        try:
            return await conn.execute(statement, params)
        except DBAPIError as exc:
            raise self._refusal(exc) from exc

    # --- PublisherAccess ------------------------------------------------------------------------

    async def may_publisher(
        self,
        ctx: TenantContext,
        action: PublisherAction,
        item_installation_id: str | None = None,
    ) -> PublisherDecision:
        """'May publisher P do X in buyer B', answered from the presented credential alone.

        A delegation (the publisher in the buyer) is allowed an ``installation.*`` action only for
        an installation its credential is scoped to and only if the delegation carries that action,
        and a support action only if it carries it **and** a live support grant backs it (A109).
        The publisher's own credential is allowed a ``buyer.*`` action only while it is an active
        publisher; the definer of each such operation checks the parent link itself. Anything else
        is refused, and a refusal is audited in the tenant the credential acts in.
        """
        _kind(ctx, DECISION_KINDS)
        decision = PublisherDecision(allowed=False, basis="none")
        if ctx.credential == "delegation":
            async with scoped_transaction(self._engine, ctx) as conn:
                facts = (await conn.execute(_DELEGATION_FACTS)).one()
            carried = set(facts.actions or ())
            if action in INSTALLATION_ACTIONS and action in carried and item_installation_id:
                try:
                    installation = to_uuid(item_installation_id, "inst")
                except (ApiError, ValueError):
                    installation = None
                if installation is not None and installation in (facts.installations or ()):
                    decision = PublisherDecision(allowed=True, basis="installation")
            elif action in SUPPORT_ACTIONS and action in carried and facts.grants:
                decision = PublisherDecision(
                    allowed=True,
                    basis="support_grant",
                    grant_id=from_uuid(facts.grants[0], "sgr"),
                )
        elif action in BUYER_ACTIONS:
            state = await self.get_tenant_state(ctx)
            if state.is_publisher and state.kind == "standard" and state.state == "active":
                decision = PublisherDecision(allowed=True, basis="parent_link")
        if not decision.allowed:
            await self._record(
                None,
                ctx,
                "tenancy.publisher_access.refused",
                "publisher_action",
                action,
                {"installation_id": item_installation_id},
            )
        return decision

    async def delegation_actions(self, ctx: TenantContext) -> frozenset[str]:
        """The presented delegation's own actions, through ``oaf.current_delegation_actions()``,
        the only read of its metadata row (ruling S1); empty once it is revoked or expired."""
        _kind(ctx, frozenset({"delegation"}))
        async with scoped_transaction(self._engine, ctx) as conn:
            actions = (await conn.execute(_DELEGATION_ACTIONS)).scalar_one()
        return frozenset(actions or ())

    async def issue_delegation_token(
        self,
        ctx: TenantContext,
        *,
        installation_id: str | None = None,
        support_grant_id: str | None = None,
        actions: Sequence[str],
    ) -> DelegationToken:
        """The publisher's delegation into one buyer, for one installation or one live grant.

        In one transaction: the buyer of the caller's own installation or live grant, M1's mint
        (which reads the buyer again from the authority row and sets the expiry: 15 minutes,
        capped at the grant's), then A70, which ties the metadata row to that credential and
        returns its expiry. The token is shown once, as a ``SecretStr``; nothing stores it.
        """
        _kind(ctx, GRANT_KINDS)
        if (installation_id is None) == (support_grant_id is None):
            raise ApiError("request.validation", status=422)
        wanted = list(dict.fromkeys(actions))
        if not wanted or not all(isinstance(a, str) and a for a in wanted):
            raise ApiError("request.validation", status=422)
        await self._refuse_if_suspended(ctx)
        await self._authorize(ctx, "tenancy.manage")
        allowed = INSTALLATION_ACTIONS if installation_id is not None else SUPPORT_ACTIONS
        if not set(wanted) <= allowed:
            raise ApiError("tenant.action_not_allowed", status=403)
        # The identity refusal (glue PR #213): an id that is unknown, malformed, not the caller's,
        # or names the caller's own tenant as buyer is tenant.no_access, for an installation and a
        # grant alike. Only the caller's own grant that is not live is tenant.grant_not_active.
        missing = "tenant.no_access"
        if installation_id is not None:
            installation = _id(installation_id, "inst", missing)
            grant = None
        else:
            assert support_grant_id is not None
            installation = None
            grant = _id(support_grant_id, "sgr", missing)
        credentials = self._delegations()
        delegation = new_id("dlg")
        async with scoped_transaction(self._engine, ctx) as conn:
            found = (
                await self._grant_call(
                    conn,
                    _DELEGATION_BUYER,
                    {"installation": installation, "grant": grant},
                )
            ).one_or_none()
            if found is None:
                raise ApiError(missing, status=ACCESS_CODES[missing])
            if not found.active:
                raise ApiError("tenant.grant_not_active", status=403)
            buyer_id = from_uuid(found.buyer_id, "ten")
            # A mint refused after that read lost a race with a revoke or an expiry (a grant) or
            # with the end of the installation's access; the grant was the caller's when read.
            refused = "tenant.no_access" if grant is None else "tenant.grant_not_active"
            value, digest = credentials.delegation_value(buyer_id)
            try:
                await credentials.mint_delegation_credential(
                    ctx,
                    digest,
                    None if installation is None else from_uuid(installation, "inst"),
                    None if grant is None else from_uuid(grant, "sgr"),
                    self._clock() + DELEGATION_LIFETIME,
                    conn=conn,
                )
            except ApiError as exc:
                if exc.code == "auth.forbidden":
                    raise ApiError(refused, status=ACCESS_CODES[refused]) from None
                raise
            expires_at = (
                await self._grant_call(
                    conn,
                    _RECORD,
                    {
                        "delegation": to_uuid(delegation, "dlg"),
                        "installation": installation,
                        "grant": grant,
                        "actions": wanted,
                        "credential": digest,
                    },
                )
            ).scalar_one()
            await self._record(
                conn,
                ctx,
                "tenancy.delegation.issued",
                "delegation",
                delegation,
                {
                    "buyer_id": buyer_id,
                    "installation_id": installation_id,
                    "support_grant_id": support_grant_id,
                    "actions": sorted(wanted),
                    "expires_at": expires_at.isoformat(),
                },
            )
        return DelegationToken(
            token=value,
            delegation_id=delegation,
            buyer_id=buyer_id,
            actions=frozenset(wanted),
            expires_at=expires_at,
        )

    async def issue_install_delegation(
        self, ctx: TenantContext, buyer_id: str
    ) -> tuple[DelegationToken, str]:
        """M14 only, in process: the publisher's first install into its own active buyer.

        M1's ``oaf.mint_install_delegation`` checks the parent link and allocates the new
        installation; A70 records the delegation with ``installation.manage`` only.
        """
        _kind(ctx, GRANT_KINDS)
        await self._refuse_if_suspended(ctx)
        if buyer_id == ctx.tenant_id:
            raise ApiError("tenant.not_parent", status=403)
        buyer = from_uuid(_id(buyer_id, "ten", "tenant.not_parent"), "ten")
        credentials = self._delegations()
        value, digest = credentials.delegation_value(buyer)
        delegation = new_id("dlg")
        actions = ["installation.manage"]
        async with scoped_transaction(self._engine, ctx) as conn:
            try:
                installation_id = await credentials.mint_install_delegation(
                    ctx, digest, buyer, self._clock() + DELEGATION_LIFETIME, conn=conn
                )
            except ApiError as exc:
                if exc.code == "auth.forbidden":
                    raise ApiError("tenant.not_parent", status=403) from None
                raise
            expires_at = (
                await self._grant_call(
                    conn,
                    _RECORD,
                    {
                        "delegation": to_uuid(delegation, "dlg"),
                        "installation": to_uuid(installation_id, "inst"),
                        "grant": None,
                        "actions": actions,
                        "credential": digest,
                    },
                )
            ).scalar_one()
            await self._record(
                conn,
                ctx,
                "tenancy.delegation.issued",
                "delegation",
                delegation,
                {
                    "buyer_id": buyer,
                    "installation_id": installation_id,
                    "actions": actions,
                    "expires_at": expires_at.isoformat(),
                },
            )
        token = DelegationToken(
            token=value,
            delegation_id=delegation,
            buyer_id=buyer,
            actions=frozenset(actions),
            expires_at=expires_at,
        )
        return token, installation_id

    async def record_installation_access(
        self, ctx: TenantContext, installation_id: str, publisher: TenantRef
    ) -> None:
        """Phase 5 (A29, M14; coordinator ruling S2 on oaf-api#138): no phase 1 definer writes
        ``oaf.installations``, so this answers 503 rather than a success nothing recorded."""
        raise ApiError("platform.unavailable", status=503)

    async def end_installation_access(self, ctx: TenantContext, installation_id: str) -> None:
        """Every outstanding delegation of the installation, revoked at once (M01
        ``revoke_delegations``), and the revocation audited, in one transaction.

        The installation row itself stays until phase 5 (ruling S2): see the module docstring. A
        caller that is neither the installation's buyer nor its publisher is
        ``tenant.installation_not_allowed``, as is an id that names nothing.
        """
        _kind(ctx, GRANT_KINDS)
        await self._refuse_if_suspended(ctx)
        code = "tenant.installation_not_allowed"
        installation = from_uuid(_id(installation_id, "inst", code), "inst")
        credentials = self._delegations()
        async with scoped_transaction(self._engine, ctx) as conn:
            try:
                await credentials.revoke_delegations(ctx, installation_id=installation, conn=conn)
            except ApiError as exc:
                if exc.code == "auth.forbidden":
                    raise ApiError(code, status=ACCESS_CODES[code]) from None
                raise
            await self._record(
                conn,
                ctx,
                "tenancy.installation_access.ended",
                "installation",
                installation,
                None,
            )

    # --- SupportGrants --------------------------------------------------------------------------

    async def request(
        self,
        ctx: TenantContext,
        buyer_id: str,
        actions: Sequence[SupportAction],
        duration: timedelta,
        reason: str,
    ) -> SupportGrant:
        """A67: the publisher asks one of its own buyers for time-boxed access.

        The duration counts in whole hours, as the public request does (``duration_hours``); A67
        refuses more than 24. The request reads no member of the buyer: the email is the buyer's
        consumer's to send (module docstring).
        """
        _kind(ctx, GRANT_KINDS)
        await self._refuse_if_suspended(ctx)
        await self._authorize(ctx, "tenancy.manage")
        if buyer_id == ctx.tenant_id:
            raise ApiError("tenant.not_parent", status=403)
        buyer = _id(buyer_id, "ten", "tenant.not_parent")
        seconds = duration.total_seconds()
        if seconds <= 0 or seconds % 3600:
            raise ApiError("request.validation", status=422)
        async with scoped_transaction(self._engine, ctx) as conn:
            row = (
                await self._grant_call(
                    conn,
                    _REQUEST,
                    {
                        "buyer": buyer,
                        "actions": list(actions),
                        "duration": duration,
                        "reason": reason,
                    },
                )
            ).one()
            name = (await conn.execute(_OWN_NAME)).scalar_one()
            out = _grant(row, name, from_uuid(row.buyer_id, "ten"))
            await self._record(
                conn,
                ctx,
                "tenancy.support_grant.requested",
                "support_grant",
                out.id,
                {"buyer_id": out.buyer_id, "actions": sorted(out.actions)},
            )
        return out

    async def decide(self, ctx: TenantContext, grant_id: str, approve: bool) -> SupportGrant:
        """A69: the buyer's admin or owner approves or rejects, in a session; approval starts the
        clock. A delegation -- the publisher acting in the buyer -- is refused by its kind."""
        _kind(ctx, DECIDE_KINDS)
        await self._refuse_if_suspended(ctx)
        await self._authorize(ctx, "tenancy.manage")
        grant = _id(grant_id, "sgr", "tenant.grant_not_found")
        state = "approved" if approve else "rejected"
        async with scoped_transaction(self._engine, ctx) as conn:
            row = (await self._grant_call(conn, _SET_STATE, {"grant": grant, "state": state})).one()
            name = (await conn.execute(_PARENT_NAME)).scalar_one()
            out = _grant(row, name or "", None)
            await self._record(
                conn,
                ctx,
                f"tenancy.support_grant.{state}",
                "support_grant",
                out.id,
                {"expires_at": out.expires_at.isoformat() if out.expires_at else None},
            )
        return out

    async def revoke(self, ctx: TenantContext, grant_id: str) -> SupportGrant:
        """A69, then every delegation under the grant revoked through M01 ``revoke_delegations``,
        in the same transaction: the buyer's admin or the requesting publisher ends it at once."""
        _kind(ctx, GRANT_KINDS)
        await self._refuse_if_suspended(ctx)
        await self._authorize(ctx, "tenancy.manage")
        grant = _id(grant_id, "sgr", "tenant.grant_not_found")
        credentials = self._delegations()
        async with scoped_transaction(self._engine, ctx) as conn:
            row = (
                await self._grant_call(conn, _SET_STATE, {"grant": grant, "state": "revoked"})
            ).one()
            await credentials.revoke_delegations(
                ctx, support_grant_id=from_uuid(grant, "sgr"), conn=conn
            )
            if row.buyer_id is not None:  # A69 names the buyer to the publisher's side only
                name = (await conn.execute(_OWN_NAME)).scalar_one()
                out = _grant(row, name, from_uuid(row.buyer_id, "ten"))
            else:
                name = (await conn.execute(_PARENT_NAME)).scalar_one()
                out = _grant(row, name or "", None)
            await self._record(
                conn, ctx, "tenancy.support_grant.revoked", "support_grant", out.id, None
            )
        return out

    async def list_for_buyer(
        self,
        ctx: TenantContext,
        params: PageParams,
        state: GrantState | None = None,
    ) -> Page[SupportGrant]:
        """The caller's own grants, every state, read behind the wall (admin+, section 3). The
        buyer sees its publisher by name only, never by id."""
        _kind(ctx, GRANT_KINDS)
        await self._authorize(ctx, "tenancy.support_grants.read")
        after = _cursor(params)
        async with scoped_transaction(self._engine, ctx) as conn:
            rows = list(
                (
                    await conn.execute(
                        _LIST_OWN, {"after": after, "state": state, "limit": params.limit + 1}
                    )
                ).all()
            )
            name = (await conn.execute(_PARENT_NAME)).scalar_one() if rows else None
        return _page(rows, params, lambda r: _grant(r, name or "", None))

    async def list_for_publisher(
        self, ctx: TenantContext, params: PageParams
    ) -> Page[SupportGrant]:
        """A68: the grants the caller's tenant asked for, each naming its buyer."""
        _kind(ctx, GRANT_KINDS)
        await self._authorize(ctx, "tenancy.read")
        after = _cursor(params)
        async with scoped_transaction(self._engine, ctx) as conn:
            rows = list(
                (
                    await self._grant_call(
                        conn, _LIST_REQUESTED, {"limit": params.limit + 1, "after": after}
                    )
                ).all()
            )
            name = (await conn.execute(_OWN_NAME)).scalar_one()
        return _page(rows, params, lambda r: _grant(r, name, from_uuid(r.buyer_id, "ten")))


# What the support-request mail is rendered with: nothing. The template takes no placeholder.
SUPPORT_GRANT_REQUESTED_PARAMS: dict[str, str] = {}


class SupportGrantRequestMail:
    """The buyer-side consumer of ``tenancy.support_grant.requested`` (M02 section 4, ruled
    2026-11-01): run as a ``job`` bound to the buyer, it mails each of the buyer's owners and admins
    the ``support_grant_requested`` template in the member's own language, and nobody else.

    ``send_email`` answering ``not_configured`` is not a failure: the grant exists either way and
    the buyer sees it in ``listSupportGrants``. The mail carries no link: the console has no page
    for a support request yet, and the template asks for nothing beyond what is passed here
    (``SUPPORT_GRANT_REQUESTED_PARAMS``), so no placeholder is left standing in the text.
    """

    def __init__(self, members: MembersWithRole, email: SendsEmail) -> None:
        self._members = members
        self._email = email

    async def deliver(self, ctx: TenantContext, event_id: UUID | None = None) -> list[SendResult]:
        """One message to each owner and admin of the job's tenant. ``event_id`` is the worker's
        handler argument; the mail needs nothing from the event, so it is not read."""
        _kind(ctx, frozenset({"job"}))
        contacts = await self._members.list_members_with_role(ctx, ["owner", "admin"])
        results = []
        # One message per address: a member listed twice still gets one email.
        for address in sorted({c.email for c in contacts}):
            contact = next(c for c in contacts if c.email == address)
            language: Literal["en", "es"] = "es" if contact.language == "es" else "en"
            results.append(
                await self._email.send_email(
                    ctx,
                    "support_grant_requested",
                    address,
                    language,
                    dict(SUPPORT_GRANT_REQUESTED_PARAMS),
                )
            )
        return results
