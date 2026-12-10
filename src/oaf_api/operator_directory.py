# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The installation operator's directory: every workspace and every user, read only.

``listWorkspaceDirectory`` and ``listUserDirectory`` (M01 and M02 section 3). Each answers one
module's rows and names from the other's: a workspace's owners are M1's users, a user's workspaces
are M2's tenants. Neither module reads the other's tables, so the join is made here, outside both
packages, as ``assignment_targets`` does for M5.

**Who may call them.** A session, and only the installation operator's: the kind is checked first,
then ``require_operator`` with a recent second factor, as on every other operator route. Both
definers underneath refuse anyone who is not the operator again, so a caller that reaches them some
other way reads nothing. Neither operation writes anything.

**What they never answer.** No workspace data (agents, runs, connections, secrets, files), no
password hash, two-factor seed, token or credential. A workspace row is its lifecycle row, its
member count and its owners' names and emails; a user row is the account, its state, whether
two-factor is enrolled, the newest sign-in a refresh token still records, and its memberships.
"""

import re
from datetime import datetime
from typing import Annotated, Protocol
from uuid import UUID

from fastapi import APIRouter, Depends, FastAPI, Query, Request
from oaf_kernel.context import TenantContext, current_context
from oaf_kernel.errors import ApiError
from oaf_kernel.pagination import Page, PageParams, page_params
from pydantic import BaseModel, ConfigDict

from oaf_api.m01_identity.user_directory import DirectoryUser
from oaf_api.m02_tenancy.directory import DirectoryWorkspace
from oaf_api.m12_outside_doors.gateway import ApiGateway

__all__ = ["OperatorDirectory", "install_operator_directory"]

#: An operator operation is a person's decision, so only a session may make one (ADR 0020 point 4).
OPERATOR_KINDS = frozenset({"session"})
SEARCH_MAX = 200
#: How many ids one lookup of the other module's names may carry: the definers' page cap.
_LOOKUP_CHUNK = 200
_CURSOR = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


class RequiresOperator(Protocol):
    async def require_operator(
        self, ctx: TenantContext, *, recent_second_factor: bool = True
    ) -> None: ...


class UserReads(Protocol):
    async def list_users(
        self,
        ctx: TenantContext,
        *,
        after: UUID | None,
        limit: int,
        search: str | None = None,
        ids: list[UUID] | None = None,
    ) -> list[DirectoryUser]: ...


class WorkspaceReads(Protocol):
    async def list_workspaces(
        self,
        ctx: TenantContext,
        *,
        after: UUID | None,
        limit: int,
        search: str | None = None,
        ids: list[UUID] | None = None,
    ) -> list[DirectoryWorkspace]: ...


class DirectoryPerson(BaseModel):
    id: str
    name: str
    email: str


class WorkspaceDirectoryEntry(BaseModel):
    id: str
    name: str
    kind: str
    state: str
    created_at: datetime
    member_count: int
    owners: list[DirectoryPerson]


class DirectoryMembership(BaseModel):
    workspace_id: str
    workspace_name: str | None
    role: str


class UserDirectoryEntry(BaseModel):
    id: str
    name: str
    email: str
    state: str
    created_at: datetime
    two_factor_enrolled: bool
    last_sign_in_at: datetime | None
    workspaces: list[DirectoryMembership]


class WorkspaceDirectoryPage(Page[WorkspaceDirectoryEntry]):
    """Named, as M2's pages are: a generic alias would be ``Page_...`` in the document."""

    model_config = ConfigDict(title="WorkspaceDirectoryPage")


class UserDirectoryPage(Page[UserDirectoryEntry]):
    model_config = ConfigDict(title="UserDirectoryPage")


def _chunks(ids: list[UUID]) -> list[list[UUID]]:
    return [ids[i : i + _LOOKUP_CHUNK] for i in range(0, len(ids), _LOOKUP_CHUNK)]


class OperatorDirectory:
    def __init__(
        self, operator: RequiresOperator, users: UserReads, workspaces: WorkspaceReads
    ) -> None:
        self._operator = operator
        self._users = users
        self._workspaces = workspaces

    async def _admit(self, ctx: TenantContext, params: PageParams) -> UUID | None:
        """The kind, then the operator, then the caller's inputs -- in that order, so a caller who
        is not the operator learns nothing about the shape of its own cursor."""
        if ctx.credential not in OPERATOR_KINDS:
            raise ApiError("auth.credential_kind_not_accepted", status=403)
        await self._operator.require_operator(ctx, recent_second_factor=True)
        if params.cursor is None:
            return None
        if not _CURSOR.fullmatch(params.cursor):
            raise ApiError("request.bad_cursor", status=400)
        return UUID(params.cursor)

    async def workspaces(
        self, ctx: TenantContext, params: PageParams, search: str | None
    ) -> WorkspaceDirectoryPage:
        after = await self._admit(ctx, params)
        rows = await self._workspaces.list_workspaces(
            ctx, after=after, limit=params.limit + 1, search=search
        )
        more = len(rows) > params.limit
        rows = rows[: params.limit]
        owner_ids = sorted({o for r in rows for o in r.owner_ids})
        people: dict[UUID, DirectoryUser] = {}
        for chunk in _chunks(owner_ids):
            found = await self._users.list_users(ctx, after=None, limit=len(chunk), ids=chunk)
            people.update((u.id, u) for u in found)
        items = [
            WorkspaceDirectoryEntry(
                id=str(r.id),
                name=r.name,
                kind=r.kind,
                state=r.state,
                created_at=r.created_at,
                member_count=r.member_count,
                owners=[
                    DirectoryPerson(id=str(o), name=people[o].name, email=people[o].email)
                    for o in r.owner_ids
                    if o in people
                ],
            )
            for r in rows
        ]
        return WorkspaceDirectoryPage(
            items=items, next_cursor=str(rows[-1].id) if more and rows else None
        )

    async def users(
        self, ctx: TenantContext, params: PageParams, search: str | None
    ) -> UserDirectoryPage:
        after = await self._admit(ctx, params)
        rows = await self._users.list_users(ctx, after=after, limit=params.limit + 1, search=search)
        more = len(rows) > params.limit
        rows = rows[: params.limit]
        workspace_ids = sorted({w for r in rows for w, _ in r.memberships})
        names: dict[UUID, str] = {}
        for chunk in _chunks(workspace_ids):
            found = await self._workspaces.list_workspaces(
                ctx, after=None, limit=len(chunk), ids=chunk
            )
            names.update((w.id, w.name) for w in found)
        items = [
            UserDirectoryEntry(
                id=str(r.id),
                name=r.name,
                email=r.email,
                state=r.state,
                created_at=r.created_at,
                two_factor_enrolled=r.two_factor_enrolled,
                last_sign_in_at=r.last_sign_in_at,
                workspaces=[
                    DirectoryMembership(workspace_id=str(w), workspace_name=names.get(w), role=role)
                    for w, role in r.memberships
                ],
            )
            for r in rows
        ]
        return UserDirectoryPage(
            items=items, next_cursor=str(rows[-1].id) if more and rows else None
        )


# ---------------------------------------------------------------------------------- routes

router = APIRouter()

Ctx = Annotated[TenantContext, Depends(current_context)]
Params = Annotated[PageParams, Depends(page_params)]
Search = Annotated[
    str | None,
    Query(max_length=SEARCH_MAX, description="Part of a name (or, for users, an email)."),
]


def _directory(request: Request) -> OperatorDirectory:
    directory: OperatorDirectory = request.app.state.operator_directory
    return directory


Directory = Annotated[OperatorDirectory, Depends(_directory)]


@router.get(
    "/operator/directory/workspaces",
    operation_id="listWorkspaceDirectory",
    tags=["tenancy"],
    response_model=WorkspaceDirectoryPage,
)
async def list_workspace_directory(
    ctx: Ctx, params: Params, directory: Directory, search: Search = None
) -> WorkspaceDirectoryPage:
    return await directory.workspaces(ctx, params, search)


@router.get(
    "/operator/directory/users",
    operation_id="listUserDirectory",
    tags=["identity"],
    response_model=UserDirectoryPage,
)
async def list_user_directory(
    ctx: Ctx, params: Params, directory: Directory, search: Search = None
) -> UserDirectoryPage:
    return await directory.users(ctx, params, search)


def install_operator_directory(
    app: FastAPI, gateway: ApiGateway, *, directory: OperatorDirectory
) -> None:
    """Serve the two directory reads on ``app``, through ``gateway``, mounted rather than included
    so neither is reachable without the gateway's gate."""
    app.state.operator_directory = directory
    gateway.mount("operator", router)
