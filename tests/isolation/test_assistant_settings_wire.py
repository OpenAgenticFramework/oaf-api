# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Who may turn the workspace's *act without asking* on, over HTTP (OpenAgenticFramework#572,
done-when 4; contract M15 section 3 *Acting without asking*, *Who can change it*).

The kernel suite proves the rule on the service (``test_act_without_asking_only_an_admin_session_
can_change_it``, run against this service by ``tests/contract/test_m15_real.py``). What it cannot
see is the wire: the real application, each credential presented as a bearer and resolved by M1's
real resolver, and the status and error code a caller actually gets. This lives beside the
isolation suite because its ``world`` is the one fixture that builds the whole application with a
real session, an admin's API key and a run credential minted by A13.

Every refusal is followed by a read of the setting, so "refused" is shown to have written nothing,
and the positive control (the admin's own session turning it on and off) runs in the same test, so
the refusals are about the credential and not about a route that answers 403 to everybody.
"""

from collections.abc import AsyncIterator

import httpx2 as httpx
import pytest

from tests.isolation.conftest import World
from tests.isolation.test_api_isolation import app_for

pytestmark = pytest.mark.asyncio

PATH = "/v1/assistant/settings"
ON = {"act_without_asking": True}


@pytest.fixture
async def client(world: World) -> AsyncIterator[httpx.AsyncClient]:
    app = app_for(world)
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://api.test"
        ) as http:
            yield http
    finally:
        await app.state.gateway.aclose()
        await app.state.gateway.identity.resolver._engine.dispose()


def _as(bearer: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {bearer}"}


async def _builder_bearer(world: World) -> str:
    """A signed-in member of tenant A with role builder: below admin, so the role refuses it."""
    m01 = world.observability.m01
    email = "builder-572@example.test"
    await m01.member(email, world.a.label, "builder")
    return (await m01.login(email, world.a.label)).access_token.get_secret_value()


async def _setting(client: httpx.AsyncClient, bearer: str) -> object:
    got = await client.get(PATH, headers=_as(bearer))
    assert got.status_code == 200, got.text
    return got.json()["act_without_asking"]


async def test_only_an_admins_own_session_turns_it_on_over_http(
    world: World, client: httpx.AsyncClient
) -> None:
    owner = world.a.session_bearer
    builder = await _builder_bearer(world)
    assert await _setting(client, owner) is False

    # A builder's session: signed in, but below admin. It still reads the setting (the banner).
    refused = await client.put(PATH, json=ON, headers=_as(builder))
    assert (refused.status_code, refused.json()["error"]["code"]) == (403, "auth.forbidden")
    assert await _setting(client, builder) is False

    # The owner's own API key with role admin: the role would allow it, so only the kind refuses.
    # M1's Kinds row answers it before the role is read. M15 section 3 says ``auth.forbidden``; the
    # kernel suite admits either code, and this pins the one a caller gets today (so for the run).
    refused = await client.put(PATH, json=ON, headers=_as(world.a.api_key_bearer))
    assert (refused.status_code, refused.json()["error"]["code"]) == (
        403,
        "auth.credential_kind_not_accepted",
    )
    assert await _setting(client, owner) is False

    # A run's credential, minted by A13 as a claim mints it: no run may ever turn it on.
    refused = await client.put(PATH, json=ON, headers=_as(world.a.run_bearer))
    assert (refused.status_code, refused.json()["error"]["code"]) == (
        403,
        "auth.credential_kind_not_accepted",
    )
    assert await _setting(client, owner) is False

    # The positive control: the owner's own session turns it on, every member sees it, and off.
    on = await client.put(PATH, json=ON, headers=_as(owner))
    assert on.status_code == 200, on.text
    assert on.json()["act_without_asking"] is True
    assert on.json()["changed_by"] == world.a.session.actor.id
    assert await _setting(client, builder) is True
    off = await client.put(PATH, json={"act_without_asking": False}, headers=_as(owner))
    assert (off.status_code, off.json()["act_without_asking"]) == (200, False)

    # The refusals recorded nothing; the two real changes recorded one entry each.
    entries = world.su.execute(
        "SELECT count(*) FROM m13_observability.audit_entries "
        "WHERE action = 'assistant.settings.updated' AND tenant_id = %s",
        (world.a.uuid,),
    ).fetchone()
    assert entries == (2,)


async def test_the_other_tenants_admin_cannot_turn_it_on_here(
    world: World, client: httpx.AsyncClient
) -> None:
    """Tenant B's owner turning it on changes B's workspace only: A's stays off."""
    on = await client.put(PATH, json=ON, headers=_as(world.b.session_bearer))
    assert (on.status_code, on.json()["act_without_asking"]) == (200, True)
    assert await _setting(client, world.a.session_bearer) is False
