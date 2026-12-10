# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M1's half of the operator's directory: every user of the installation, read only.

One definer call, ``oaf.operator_user_directory`` (``m01_identity/0051``), in a transaction scoped
to the operator's own credential. The definer refuses anyone who is not the installation operator,
so this class asks nothing itself; the route asks ``require_operator`` first, which is the check
that also demands a recent second factor.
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
    "SELECT user_id, name, email, state, created_at, two_factor_enrolled, last_sign_in_at, "
    "memberships FROM oaf.operator_user_directory("
    "CAST(:after AS uuid), :limit, :search, CAST(:ids AS uuid[]))"
)


@dataclass(frozen=True)
class DirectoryUser:
    id: UUID
    name: str
    email: str
    state: str
    created_at: datetime
    two_factor_enrolled: bool
    last_sign_in_at: datetime | None
    #: ``(workspace id, role)``, ordered by workspace id.
    memberships: tuple[tuple[UUID, str], ...]


class PostgresUserDirectory:
    def __init__(self, engine: AsyncEngine) -> None:
        self._engine = engine

    async def list_users(
        self,
        ctx: TenantContext,
        *,
        after: UUID | None,
        limit: int,
        search: str | None = None,
        ids: list[UUID] | None = None,
    ) -> list[DirectoryUser]:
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
            DirectoryUser(
                id=r.user_id,
                name=r.name,
                email=r.email,
                state=r.state,
                created_at=r.created_at,
                two_factor_enrolled=r.two_factor_enrolled,
                last_sign_in_at=r.last_sign_in_at,
                memberships=tuple(
                    (UUID(m["workspace_id"]), str(m["role"])) for m in (r.memberships or [])
                ),
            )
            for r in rows
        ]
