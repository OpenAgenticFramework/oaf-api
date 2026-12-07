# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The directory reads M2 and the event worker need (Ruling N4; M01 section 2, amended 2026-10-29).

Both reads go through ``oaf.member_profiles()`` (A6), which returns the members of the caller's
derived tenant and nothing for any other caller, so neither can name another tenant's member. Both
admit ``session``, ``api_key``, ``run``, ``delegation`` and ``job``.
"""

from collections.abc import Sequence
from typing import cast

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import MemberContact, RateLimit, Role
from oaf_kernel.db import scoped_transaction
from oaf_kernel.ids import to_uuid
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from oaf_api.m01_identity.common import credential_facts, err, standing, user_id

DIRECTORY_KINDS = frozenset({"session", "api_key", "run", "delegation", "job"})

_PROFILES = text(
    "SELECT p.user_id, p.name, p.email, p.language, p.role FROM oaf.member_profiles() p "
    "ORDER BY p.membership_id"
)


class PostgresDirectory:
    """``list_members_with_role`` and ``describe_users`` over ``oaf.member_profiles()``."""

    def __init__(self, engine: AsyncEngine) -> None:
        self._engine = engine

    async def _profiles(self, ctx: TenantContext) -> list[MemberContact]:
        if ctx.credential not in DIRECTORY_KINDS:
            raise err("auth.credential_kind_not_accepted")
        async with scoped_transaction(self._engine, ctx) as conn:
            facts = await credential_facts(conn)
            if facts is None:
                raise err("auth.unauthenticated")
            if facts.kind not in DIRECTORY_KINDS:
                raise err("auth.credential_kind_not_accepted")
            # A session whose user is no longer a member reads nothing (it ends with the removal,
            # but may still be live in a transaction that began before it).
            if facts.kind in ("session", "api_key") and await standing(conn, facts) is None:
                raise err("auth.forbidden")
            rows = (await conn.execute(_PROFILES)).all()
        return [
            MemberContact(
                user_id=user_id(r.user_id),
                name=r.name,
                email=r.email,
                language=r.language,
                role=cast(Role, r.role),
            )
            for r in rows
        ]

    async def list_members_with_role(
        self, ctx: TenantContext, roles: Sequence[Role]
    ) -> list[MemberContact]:
        """Who to notify: the tenant's members holding one of ``roles``."""
        wanted = set(roles)
        return [c for c in await self._profiles(ctx) if c.role in wanted]

    async def describe_users(
        self, ctx: TenantContext, user_ids: Sequence[str]
    ) -> list[MemberContact]:
        """Names for display, in the order asked; a user who is not a member is left out."""
        for value in user_ids:
            to_uuid(value, "usr")  # request.bad_id on anything that is not a user id
        by_id = {c.user_id: c for c in await self._profiles(ctx)}
        return [by_id[u] for u in dict.fromkeys(user_ids) if u in by_id]

    async def rate_limit_for(self, ctx: TenantContext) -> RateLimit | None:
        """Per-key limits are phase 5: ``None`` means M12's default."""
        if ctx.credential != "api_key":
            raise err("auth.credential_kind_not_accepted")
        return None
