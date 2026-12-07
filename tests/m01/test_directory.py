# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The directory reads Task 19b needs (Ruling N4), on a real database."""

import pytest
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import to_uuid

from tests.m01.harness import RealM01Harness


async def test_list_members_with_role_returns_only_those_roles_in_own_tenant(
    harness: RealM01Harness,
) -> None:
    roles = {"A": ("owner", "admin", "builder"), "B": ("owner", "admin", "builder")}
    for tenant, held in roles.items():
        for role in held:
            email = f"{role}-{tenant.lower()}@example.com"
            await harness.user(email)
            harness.su.execute(
                "UPDATE m01_identity.users SET language = 'es' WHERE email = %s", (email,)
            )
            await harness.member(email, tenant, role)  # type: ignore[arg-type]
    ctx = await harness.member_context("builder-a@example.com", "A")
    found = await harness.members_with_role(ctx, ["owner", "admin"])
    assert sorted((c.email, c.role, c.language) for c in found) == [
        ("admin-a@example.com", "admin", "es"),
        ("owner-a@example.com", "owner", "es"),
    ]


async def test_describe_users_names_only_members_in_the_order_asked(
    harness: RealM01Harness,
) -> None:
    ana = await harness.user("ana@example.com")
    bo = await harness.user("bo@example.com")
    cy = await harness.user("cy@example.com")
    await harness.member("ana@example.com", "A", "viewer")
    await harness.member("bo@example.com", "A", "admin")
    await harness.member("cy@example.com", "B", "owner")
    ctx = await harness.context("A", "job")
    described = await harness.describe_users(ctx, [bo, cy, ana])
    assert [c.user_id for c in described] == [bo, ana]


async def test_directory_refuses_a_session_whose_user_is_no_longer_a_member(
    harness: RealM01Harness,
) -> None:
    await harness.member("stays@example.com", "A", "owner")
    gone = await harness.member("gone@example.com", "A", "viewer")
    ctx = await harness.member_context("gone@example.com", "A")
    stays = await harness.member_context("stays@example.com", "A")
    harness.su.execute(  # removed, its session left live
        "DELETE FROM oaf.memberships WHERE id = %s", (to_uuid(gone, "mbr"),)
    )
    with pytest.raises(ApiError) as exc:
        await harness.members_with_role(ctx, ["owner", "admin", "viewer"])
    assert exc.value.code == "auth.forbidden"
    assert [c.email for c in await harness.members_with_role(stays, ["owner"])] == [
        "stays@example.com"
    ]
