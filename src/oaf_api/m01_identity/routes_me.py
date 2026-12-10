# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M1's routes for the signed-in user (M01 section 3): ``getCurrentUser``, ``updateCurrentUser``,
``listMyMemberships`` and ``createMyWorkspace``, served by ``oaf-api`` through the public gateway
(oaf-api#131).

**Whose record.** Every one of the four is ``session`` only, refused for any other credential with
``auth.credential_kind_not_accepted`` before a transaction opens, and none takes a user, a
membership or a tenant from the request. The user is the session's subject, read inside the
definers that serve them:

* A139 ``oaf.my_profile()`` and A140 ``oaf.update_my_profile`` (owner ``oaf_profile_owner``) read
  and write the caller's own ``users`` row; ``oaf_app`` holds no privilege on that table.
* ``role`` and ``membership_id`` come from A6 ``oaf.member_profiles()`` in the session's own tenant,
  and ``is_operator`` from A46 ``oaf.current_credential_is_operator()``.
* A141 ``my_workspaces`` is M2's definer, reached through M2's service: the membership id,
  the workspace's name, the role and the state of each of the caller's memberships, never a tenant
  id.
* ``createMyWorkspace`` is M2's ``create_my_workspace``, reached the same way: the new workspace's
  owner is the session's subject, and whether the installation lets this person create one is
  asked inside that definer (``oaf.may_create_workspace()``, which ``may_create_workspace`` here
  reads too, so the UI offers the action only when it would be accepted).

**The profile write and its audit commit together.** ``updateCurrentUser`` records
``identity.user.updated`` with the changed field **names** only -- never a value, never the email --
on the update's own connection, so a failed audit leaves the profile as it was.

**The email is shown as entered**: the stored value, never lower-cased here.
"""

import uuid
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import Annotated, Any, Literal, Protocol, cast

from fastapi import APIRouter, Depends, FastAPI, Query, Request
from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import TenantContext, current_context
from oaf_kernel.contracts.m01_identity import Role
from oaf_kernel.contracts.m02_tenancy import TenantState
from oaf_kernel.contracts.m13_observability import AuditLog
from oaf_kernel.db import scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.internal import current_connection
from oaf_kernel.pagination import MAX_CURSOR_LENGTH, Page, decode_cursor, encode_cursor
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_api.m01_identity.common import STATUS, err, is_restore_session, membership_id, user_id
from oaf_api.m02_tenancy.service import MyWorkspace
from oaf_api.m12_outside_doors.gateway import ApiGateway

SESSION_ONLY = frozenset({"session"})
# listMyMemberships's page size (M01 section 3): narrower than the kernel's general 200.
MEMBERSHIPS_DEFAULT_LIMIT = 50
MEMBERSHIPS_MAX_LIMIT = 100
NAME_MAX = 200
AUDIT_ACTION = "identity.user.updated"

# The codes A140 raises with SQLSTATE P0001, and nothing else becomes an ApiError: any other
# database error stays a 500 rather than turning into a plausible refusal.
_DEFINER_CODES = frozenset({"auth.credential_kind_not_accepted", "request.validation"})

_PROFILE_FIELDS = "user_id, name, email, language, theme, two_factor_enrolled"
_MY_PROFILE = text(f"SELECT {_PROFILE_FIELDS} FROM oaf.my_profile()")
_UPDATE_MY_PROFILE = text(
    f"SELECT {_PROFILE_FIELDS} FROM oaf.update_my_profile(:name, :language, :theme)"
)
_MY_MEMBERSHIP = text(
    "SELECT p.membership_id, p.role FROM oaf.member_profiles() p WHERE p.user_id = :user"
)
_IS_OPERATOR = text("SELECT oaf.current_credential_is_operator()")
_MAY_CREATE_WORKSPACE = text("SELECT oaf.may_create_workspace()")

# ---------------------------------------------------------------------------------- views


class CurrentUser(BaseModel):
    """``getCurrentUser``'s and ``updateCurrentUser``'s response (M01 section 3)."""

    user_id: str
    name: str
    email: str
    language: Literal["en", "es"]
    theme: Literal["light", "dark", "system"]
    role: Role
    membership_id: str
    is_operator: bool
    two_factor_enrolled: bool
    # Whether the installation lets this person create a workspace of their own (the operator's
    # workspace-creation setting): the same answer createMyWorkspace's definer would give.
    may_create_workspace: bool


def _no_default(schema: dict[str, Any]) -> None:
    """Drop the ``default`` an absent member would otherwise document: absent means unchanged,
    and ``null`` is refused, so a ``"default": null`` in the document would describe neither."""
    schema.pop("default", None)


# Absent members default to this, and only an absent member can have it: an explicit ``null`` is
# refused by each member's type, which is not nullable. Typed ``Any`` so a non-optional annotation
# can carry it; ``model_fields_set`` is what says which members the caller sent.
_ABSENT: Any = None


class ProfileChange(BaseModel):
    """``updateCurrentUser``'s body. Every refusal is ``request.validation`` (422): an empty body,
    an explicit ``null``, an unknown member, a ``name`` blank or over 200 characters after
    trimming, a ``language`` other than ``en`` or ``es``, a ``theme`` other than ``light``,
    ``dark`` or ``system``."""

    model_config = ConfigDict(extra="forbid", title="ProfileChange")

    name: str = Field(
        default=_ABSENT, min_length=1, max_length=NAME_MAX, json_schema_extra=_no_default
    )
    language: Literal["en", "es"] = Field(default=_ABSENT, json_schema_extra=_no_default)
    theme: Literal["light", "dark", "system"] = Field(
        default=_ABSENT, json_schema_extra=_no_default
    )

    @field_validator("name", mode="before")
    @classmethod
    def _trimmed(cls, value: object) -> object:
        # Before the length check, so "trimmed 1 to 200" is measured on what will be stored.
        return value.strip() if isinstance(value, str) else value

    @model_validator(mode="after")
    def _not_empty(self) -> "ProfileChange":
        if not self.model_fields_set:
            raise ValueError("at least one of name, language or theme is required")
        return self

    def changed(self) -> list[str]:
        """The members the caller sent, by name, in a stable order: what the audit records."""
        return sorted(self.model_fields_set)


MembershipState = Literal["active", "suspended", "deleted", "setting_up"]


class MyMembership(BaseModel):
    membership_id: str
    workspace_name: str
    role: Role
    state: MembershipState


class MyMembershipPage(Page[MyMembership]):
    """``listMyMemberships``'s response. A named subclass with an explicit title, as M1's other
    pages are: FastAPI names a generic alias ``Page_MyMembership_``, which the kernel's schema-name
    rule refuses."""

    model_config = ConfigDict(title="MyMembershipPage")


class WorkspaceCreate(BaseModel):
    """``createMyWorkspace``'s body. ``name`` is trimmed, then 1 to 200 characters; ``language``
    is the workspace's default language, the caller's own when absent."""

    model_config = ConfigDict(extra="forbid", title="WorkspaceCreate")

    name: str = Field(min_length=1, max_length=NAME_MAX)
    language: Literal["en", "es"] | None = None

    @field_validator("name", mode="before")
    @classmethod
    def _trimmed(cls, value: object) -> object:
        return value.strip() if isinstance(value, str) else value


# ---------------------------------------------------------------------------------- service


class Workspaces(Protocol):
    """M2's read behind ``listMyMemberships`` (A141), as ``PostgresTenancy`` serves it."""

    async def list_my_workspaces(
        self, ctx: TenantContext, after: uuid.UUID | None, limit: int
    ) -> list[MyWorkspace]: ...

    async def get_tenant_state(self, ctx: TenantContext) -> TenantState: ...

    async def create_my_workspace(
        self, ctx: TenantContext, name: str, language: str
    ) -> MyWorkspace: ...


def _session_only(ctx: TenantContext) -> None:
    if ctx.credential not in SESSION_ONLY:
        raise err("auth.credential_kind_not_accepted")


def _definer_error(exc: DBAPIError) -> ApiError | None:
    orig = exc.orig
    if getattr(orig, "sqlstate", None) != "P0001":
        return None
    code = getattr(getattr(orig, "diag", None), "message_primary", None)
    if code not in _DEFINER_CODES:
        return None
    return ApiError(code, status=STATUS[code])


def _cursor_after(cursor: str | None, ctx: TenantContext) -> uuid.UUID | None:
    if cursor is None:
        return None
    after = decode_cursor(cursor, ctx).get("after")
    if not isinstance(after, str):
        raise ApiError("request.bad_cursor", status=400)
    try:
        return uuid.UUID(hex=after)
    except ValueError:
        raise ApiError("request.bad_cursor", status=400) from None


class Me:
    """The signed-in user's own record and memberships. One instance per process."""

    def __init__(
        self,
        engine: AsyncEngine,
        audit: AuditLog,
        workspaces: Workspaces,
        key_jobs: Callable[[], Awaitable[None]] | None = None,
    ) -> None:
        self._engine = engine
        self._audit = audit
        self._workspaces = workspaces
        # One best-effort pass of M3's key worker (``app.run_key_jobs``), run right after a new
        # workspace commits so it is keyed at once rather than at the worker's next scheduled
        # pass. None without a vault: the workspace then waits for the worker, as a sign-up's does.
        self._key_jobs = key_jobs

    async def _current(self, conn: AsyncConnection, profile: Any) -> CurrentUser:
        """The response, from A139's (or A140's) row and the session's own tenant."""
        if profile is None:
            # A live session always has a subject; a row missing here means the credential the
            # gateway admitted is no longer one A139 recognises.
            raise err("auth.unauthenticated")
        member = (await conn.execute(_MY_MEMBERSHIP, {"user": profile.user_id})).first()
        if member is None:
            raise err("auth.forbidden")
        operator = (await conn.execute(_IS_OPERATOR)).scalar_one()
        may_create = (await conn.execute(_MAY_CREATE_WORKSPACE)).scalar_one()
        return CurrentUser(
            user_id=user_id(profile.user_id),
            name=profile.name,
            email=profile.email,
            language=profile.language,
            theme=profile.theme,
            role=cast(Role, member.role),
            membership_id=membership_id(member.membership_id),
            is_operator=bool(operator),
            two_factor_enrolled=bool(profile.two_factor_enrolled),
            may_create_workspace=bool(may_create),
        )

    async def get_current_user(self, ctx: TenantContext) -> CurrentUser:
        _session_only(ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            return await self._current(conn, (await conn.execute(_MY_PROFILE)).first())

    async def update_current_user(self, ctx: TenantContext, change: ProfileChange) -> CurrentUser:
        _session_only(ctx)
        # A session in a deleted workspace is admitted to restore and reads only (ruling R16;
        # M01 section 2's resolver row): its owners' restore sessions, which ``authorize`` does not
        # see here because this route declares no action. The profile is the user's, not the
        # workspace's, but it is still a write.
        if (await self._workspaces.get_tenant_state(ctx)).state == "deleted":
            raise err("tenant.deleted")
        sent = change.model_fields_set
        parameters = {
            "name": change.name if "name" in sent else None,
            "language": change.language if "language" in sent else None,
            "theme": change.theme if "theme" in sent else None,
        }
        async with scoped_transaction(self._engine, ctx) as conn:
            # And after its restore, still a restore session: reads only (M01 section 3).
            if await is_restore_session(conn):
                raise err("auth.forbidden")
            try:
                row = (await conn.execute(_UPDATE_MY_PROFILE, parameters)).first()
            except DBAPIError as exc:
                raise _definer_error(exc) or exc from exc
            view = await self._current(conn, row)
            # The audit row is written on this connection, so it commits with the update or not
            # at all. M13's audit log joins a published connection only when it is bound to this
            # same context, which ``scoped_transaction`` has just done.
            published = current_connection.set(conn)
            try:
                await self._audit.record_audit(
                    ctx,
                    AuditEntry(
                        tenant_id=ctx.tenant_id,
                        actor=ctx.actor,
                        source=ctx.source,
                        action=AUDIT_ACTION,
                        target_kind="user",
                        target_id=view.user_id,
                        before=None,
                        after={"fields": change.changed()},
                        at=datetime.now(UTC),
                        request_id=ctx.request_id,
                    ),
                )
            finally:
                current_connection.reset(published)
        return view

    async def list_my_memberships(
        self, ctx: TenantContext, limit: int, cursor: str | None
    ) -> Page[MyMembership]:
        _session_only(ctx)
        if not 1 <= limit <= MEMBERSHIPS_MAX_LIMIT:
            raise err("request.validation")
        rows = await self._workspaces.list_my_workspaces(ctx, _cursor_after(cursor, ctx), limit)
        items = [
            MyMembership(
                membership_id=membership_id(r.membership_id),
                workspace_name=r.workspace_name,
                role=cast(Role, r.role),
                state=cast(MembershipState, r.state),
            )
            for r in rows
        ]
        # A full page carries a cursor; following it to an empty page is how the end is read.
        last = rows[-1].membership_id if len(rows) == limit else None
        return Page[MyMembership](
            items=items,
            next_cursor=None if last is None else encode_cursor({"after": last.hex}, ctx),
        )

    async def create_my_workspace(self, ctx: TenantContext, body: WorkspaceCreate) -> MyMembership:
        """A workspace of the caller's own, which the caller owns; then one key-worker pass.

        A restore session reads only, and a session in a deleted workspace may only restore, as
        ``updateCurrentUser`` has it. The language defaults to the caller's own.
        """
        _session_only(ctx)
        if (await self._workspaces.get_tenant_state(ctx)).state == "deleted":
            raise err("tenant.deleted")
        language: str | None = body.language
        async with scoped_transaction(self._engine, ctx) as conn:
            if await is_restore_session(conn):
                raise err("auth.forbidden")
            if language is None:
                profile = (await conn.execute(_MY_PROFILE)).first()
                language = profile.language if profile is not None else "en"
        assert language is not None
        created = await self._workspaces.create_my_workspace(ctx, body.name, language)
        state: MembershipState = "setting_up"
        if self._key_jobs is not None:
            await self._key_jobs()
            # Read back rather than assumed: the pass is best effort and may have left the job.
            for row in await self._workspaces.list_my_workspaces(
                ctx, _before(created.membership_id), 1
            ):
                if row.membership_id == created.membership_id:
                    state = cast(MembershipState, row.state)
        return MyMembership(
            membership_id=membership_id(created.membership_id),
            workspace_name=created.workspace_name,
            role="owner",
            state=state,
        )


def _before(membership: uuid.UUID) -> uuid.UUID:
    """The membership id just below ``membership``, so a one-row page after it is that row."""
    return uuid.UUID(int=membership.int - 1)


# ---------------------------------------------------------------------------------- routes

# No prefix: the gateway mounts this router under the API version and attaches its own gate.
router = APIRouter(tags=["identity"])

Ctx = Annotated[TenantContext, Depends(current_context)]


def _me(request: Request) -> Me:
    me: Me = request.app.state.me
    return me


Service = Annotated[Me, Depends(_me)]


@router.get("/me", operation_id="getCurrentUser")
async def get_current_user(ctx: Ctx, me: Service) -> CurrentUser:
    return await me.get_current_user(ctx)


@router.patch("/me", operation_id="updateCurrentUser")
async def update_current_user(ctx: Ctx, me: Service, body: ProfileChange) -> CurrentUser:
    return await me.update_current_user(ctx, body)


@router.get("/me/memberships", operation_id="listMyMemberships", response_model=MyMembershipPage)
async def list_my_memberships(
    ctx: Ctx,
    me: Service,
    limit: Annotated[
        int,
        Query(
            ge=1,
            le=MEMBERSHIPS_MAX_LIMIT,
            description=f"Page size, 1-{MEMBERSHIPS_MAX_LIMIT}.",
        ),
    ] = MEMBERSHIPS_DEFAULT_LIMIT,
    cursor: Annotated[
        str | None,
        Query(max_length=MAX_CURSOR_LENGTH, description="Opaque cursor from `next_cursor`."),
    ] = None,
) -> Page[MyMembership]:
    return await me.list_my_memberships(ctx, limit, cursor)


@router.post(
    "/me/workspaces", operation_id="createMyWorkspace", status_code=201, response_model=MyMembership
)
async def create_my_workspace(ctx: Ctx, me: Service, body: WorkspaceCreate) -> MyMembership:
    return await me.create_my_workspace(ctx, body)


def install_me(app: FastAPI, gateway: ApiGateway, *, me: Me) -> None:
    """Serve the signed-in user's routes on ``app``, through ``gateway``, as ``install_identity``
    serves M1's member routes: mounted rather than included, so none is reachable without the
    gateway's gate."""
    app.state.me = me
    gateway.mount("m01_identity", router)
