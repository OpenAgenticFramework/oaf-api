# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""An ``approval_link`` never crosses tenants (oaf-api#62; ruling R16, ADR 0014).

The links are real ones, minted by M13's in-process handle (``oaf.mint_approval_link``) under each
tenant owner's session. Three walls are measured:

* **the database's**: under a tenant's link, no tenant table the application login reads shows a
  row of the other tenant. The paired control shows the link is live in its own tenant (the
  database names its kind), so the zeros are the walls and not a dead credential;
* **the resolver's**: the same value with the other tenant's boundary id in its tenant part names
  no row (``auth.unauthenticated``), since the hash covers the whole value;
* **the definer's**: a tenant's notifier cannot mint a link for the other tenant's member, even
  for a pending action of its own tenant.
"""

from datetime import timedelta

import pytest
from oaf_kernel.db import scoped_transaction
from oaf_kernel.errors import ApiError
from pydantic import SecretStr
from sqlalchemy import text

from oaf_api.m01_identity.approval_links import approval_link_issuer
from tests.isolation.conftest import Tenant, World, tenant_tables
from tests.isolation.test_db_layer import READABLE_BY_THE_APP

ACTION = f"pact_{7:032x}"


async def _link(world: World, me: Tenant) -> SecretStr:
    m01 = world.observability.m01
    m01.plant_pending_action(me.tenant_id, ACTION)  # M9's pending action, in this tenant
    return await approval_link_issuer("M13", m01.engine).issue_approval_link(
        me.session, ACTION, me.session.actor.id, m01.now() + timedelta(hours=1)
    )


@pytest.mark.parametrize("reader", ["a", "b"])
async def test_an_approval_link_sees_no_row_of_the_other_tenant(world: World, reader: str) -> None:
    me: Tenant = getattr(world, reader)
    them = world.other(me)
    link = await world.observability.m01.resolve_bearer(await _link(world, me))
    assert link.credential == "approval_link" and link.tenant_id == me.tenant_id
    leaked: list[str] = []
    async with scoped_transaction(world.observability.engine, link) as conn:
        # The control: the database admits the link in its own tenant.
        kind = (await conn.execute(text("SELECT oaf.current_credential_kind()"))).scalar_one()
        assert kind == "approval_link"
        for qualified, column in sorted(tenant_tables().items()):
            if qualified not in READABLE_BY_THE_APP:
                continue
            seen = (
                await conn.execute(
                    text(f"SELECT count(*) FROM {qualified} WHERE {column} = :t"),  # noqa: S608
                    {"t": them.uuid},
                )
            ).scalar_one()
            if seen:
                leaked.append(f"{qualified}: {seen} row(s) of {them.label}")
    assert leaked == []


async def test_an_approval_link_with_the_other_tenant_part_resolves_to_nothing(
    world: World,
) -> None:
    value = (await _link(world, world.a)).get_secret_value()
    prefix, own, secret = value.split("_", 3)[0], world.a.uuid.hex, value.rsplit("_", 1)[1]
    assert value == f"{prefix}_ten_{own}_{secret}"
    swapped = SecretStr(f"{prefix}_ten_{world.b.uuid.hex}_{secret}")
    with pytest.raises(ApiError) as refused:
        await world.observability.m01.resolve_bearer(swapped)
    assert refused.value.code == "auth.unauthenticated"
    # The control: the value as minted resolves.
    assert (await world.observability.m01.resolve_bearer(SecretStr(value))).tenant_id == (
        world.a.tenant_id
    )


async def test_no_link_is_minted_for_the_other_tenants_member(world: World) -> None:
    m01 = world.observability.m01
    m01.plant_pending_action(world.a.tenant_id, ACTION)
    with pytest.raises(ApiError) as refused:
        await approval_link_issuer("M13", m01.engine).issue_approval_link(
            world.a.session, ACTION, world.b.session.actor.id, m01.now() + timedelta(hours=1)
        )
    assert refused.value.code == "auth.forbidden"
