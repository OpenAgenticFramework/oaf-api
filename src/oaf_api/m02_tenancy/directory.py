# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M2's half of the operator's directory: every workspace with its member count and owner ids.

One definer call, ``m02_tenancy.operator_workspace_directory`` (``0033``), in a transaction scoped
to the operator's own credential. The definer refuses anyone who is not the installation operator;
the route asks ``require_operator`` first, which is the check that also demands a recent second
factor. No workspace data is read: the definer answers the lifecycle row and membership counts only.
"""

from dataclasses import dataclass
from datetime import datetime
from typing import Any
from uuid import UUID

from oaf_kernel.context import TenantContext
from oaf_kernel.db import scoped_transaction
from oaf_kernel.errors import ApiError
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncEngine

_DIRECTORY = text(
    "SELECT id, name, kind, state, created_at, member_count, owner_ids "
    "FROM m02_tenancy.operator_workspace_directory("
    "CAST(:after AS uuid), :limit, :search, CAST(:ids AS uuid[]))"
)


@dataclass(frozen=True)
class DirectoryWorkspace:
    id: UUID
    name: str
    kind: str
    state: str
    created_at: datetime
    member_count: int
    owner_ids: tuple[UUID, ...]


class PostgresWorkspaceDirectory:
    def __init__(self, engine: AsyncEngine) -> None:
        self._engine = engine

    async def list_workspaces(
        self,
        ctx: TenantContext,
        *,
        after: UUID | None,
        limit: int,
        search: str | None = None,
        ids: list[UUID] | None = None,
    ) -> list[DirectoryWorkspace]:
        params: dict[str, Any] = {
            "after": None if after is None else str(after),
            "limit": limit,
            "search": search,
            "ids": None if ids is None else [str(i) for i in ids],
        }
        async with scoped_transaction(self._engine, ctx) as conn:
            try:
                rows = (await conn.execute(_DIRECTORY, params)).all()
            except DBAPIError as exc:
                if getattr(exc.orig, "sqlstate", None) == "42501":
                    raise ApiError("auth.operator_required", status=403) from exc
                raise
        return [
            DirectoryWorkspace(
                id=r.id,
                name=r.name,
                kind=r.kind,
                state=r.state,
                created_at=r.created_at,
                member_count=r.member_count,
                owner_ids=tuple(r.owner_ids or ()),
            )
            for r in rows
        ]
