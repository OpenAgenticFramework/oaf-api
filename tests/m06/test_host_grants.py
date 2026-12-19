# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""An agent's host grants over the real M6 (OpenAgenticFramework#55).

The kernel fake's cases (``oaf_kernel.fakes.m06_agents``, ``add_host_grant``,
``list_host_grants``, ``revoke_host_grant``) on the real store, and the review focus of the plan:
who may add, list and revoke; another tenant's agent; two answers at once; a host that is not a
plain name.
"""

import asyncio
from datetime import timedelta

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m06_agents import HostGrantCreate
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id

from oaf_api.m06_agents.host_grants import MAX_LISTED_HOSTS, listed_hosts
from tests.m06.harness import RealAgentsHarness


async def _code(awaitable: object) -> str | None:
    try:
        await awaitable  # type: ignore[misc]
    except ApiError as exc:
        return exc.code
    return None


def _grant(agent_id: str, host: str = "mistral.ai", run: str = "run_1") -> HostGrantCreate:
    return HostGrantCreate(agent_id=agent_id, host=host, from_run_id=run)


def _rows(harness: RealAgentsHarness) -> list[tuple[str, str]]:
    """Every grant in the database, wall bypassed: (tenant, host)."""
    return [
        (str(t), h)
        for t, h in harness.su.execute(
            "SELECT tenant_id, host FROM m06_agents.host_grants ORDER BY tenant_id, host"
        ).fetchall()
    ]


async def _agent(harness: RealAgentsHarness, ctx: TenantContext) -> str:
    return (await harness.service.create_agent(ctx, "Feed", None)).id


async def test_host_grants_are_added_once_listed_and_revoked(harness: RealAgentsHarness) -> None:
    owner = await harness.context("t1", "session", "owner")
    agent = await _agent(harness, owner)
    first = await harness.service.add_host_grant(owner, _grant(agent))
    assert (first.agent_id, first.host, first.from_run_id) == (agent, "mistral.ai", "run_1")
    assert first.granted_by == owner.actor
    await harness.advance(timedelta(minutes=1))
    again = await harness.service.add_host_grant(owner, _grant(agent, run="run_2"))
    assert again == first
    assert await harness.service.list_host_grants(owner, agent) == [first]
    await harness.service.revoke_host_grant(owner, agent, "mistral.ai")
    assert await harness.service.list_host_grants(owner, agent) == []
    assert (
        await _code(harness.service.revoke_host_grant(owner, agent, "mistral.ai"))
        == "agent.host_grant_not_found"
    )
    actions = harness.audit_actions("t1")
    assert actions.count("agents.host_grant.added") == 1, actions
    assert actions.count("agents.host_grant.revoked") == 1, actions


async def test_revoking_a_missing_grant_is_a_404(harness: RealAgentsHarness) -> None:
    owner = await harness.context("t1", "session", "owner")
    agent = await _agent(harness, owner)
    try:
        await harness.service.revoke_host_grant(owner, agent, "mistral.ai")
    except ApiError as exc:
        assert (exc.code, exc.status) == ("agent.host_grant_not_found", 404)
    else:
        raise AssertionError("revoked a grant that does not exist")


async def test_a_session_that_may_not_edit_the_agent_adds_no_grant(
    harness: RealAgentsHarness,
) -> None:
    """Review focus 4: a reader is refused ``auth.forbidden`` and the owner's grant stays; a
    member who cannot read the agent gets ``agent.not_found`` and learns nothing."""
    owner = await harness.context("t1", "session", "owner")
    agent = await _agent(harness, owner)
    planted = await harness.service.add_host_grant(owner, _grant(agent))
    reader = await harness.context("t1", "session", "operator")
    harness.share_agent(reader, agent)
    stranger = await harness.context("t1", "session", "operator")
    assert await harness.service.list_host_grants(reader, agent) == [planted]
    assert (
        await _code(harness.service.add_host_grant(reader, _grant(agent, "other.example")))
        == "auth.forbidden"
    )
    assert (
        await _code(harness.service.revoke_host_grant(reader, agent, "mistral.ai"))
        == "auth.forbidden"
    )
    for call in (
        harness.service.add_host_grant(stranger, _grant(agent, "other.example")),
        harness.service.revoke_host_grant(stranger, agent, "mistral.ai"),
        harness.service.list_host_grants(stranger, agent),
    ):
        assert await _code(call) == "agent.not_found"
    assert await harness.service.list_host_grants(owner, agent) == [planted]
    assert [h for _, h in _rows(harness)] == ["mistral.ai"]


async def test_a_grant_on_an_unknown_agent_is_agent_not_found(harness: RealAgentsHarness) -> None:
    """Review focus 5: an id that is no agent, and another tenant's real agent, are both
    ``agent.not_found``, and no row is written in either tenant."""
    owner = await harness.context("t1", "session", "owner")
    other = await harness.context("t2", "session", "owner")
    theirs = await _agent(harness, other)
    for agent_id in (new_id("agt"), theirs):
        assert await _code(harness.service.add_host_grant(owner, _grant(agent_id))) == (
            "agent.not_found"
        )
        assert await _code(harness.service.list_host_grants(owner, agent_id)) == "agent.not_found"
        assert (
            await _code(harness.service.revoke_host_grant(owner, agent_id, "mistral.ai"))
            == "agent.not_found"
        )
    assert _rows(harness) == []


async def test_add_host_grant_takes_a_session_only(harness: RealAgentsHarness) -> None:
    owner = await harness.context("t1", "session", "owner")
    agent = await _agent(harness, owner)
    for kind in ("api_key", "run", "job"):
        ctx = await harness.context("t1", kind, "owner" if kind == "api_key" else None)  # type: ignore[arg-type]
        assert (
            await _code(harness.service.add_host_grant(ctx, _grant(agent)))
            == "auth.credential_kind_not_accepted"
        ), kind
    assert _rows(harness) == []


async def test_two_answers_at_once_store_one_grant(harness: RealAgentsHarness) -> None:
    """Review focus 2: two runs' cards answered **Always** together: one grant, both answers
    succeed with it, one audit entry."""
    owner = await harness.context("t1", "session", "owner")
    agent = await _agent(harness, owner)
    one, two = await asyncio.gather(
        harness.service.add_host_grant(owner, _grant(agent, run="run_1")),
        harness.service.add_host_grant(owner, _grant(agent, run="run_2")),
    )
    assert one == two
    assert [h for _, h in _rows(harness)] == ["mistral.ai"]
    assert harness.audit_actions("t1").count("agents.host_grant.added") == 1


async def test_revoke_refuses_a_host_that_is_not_plain(harness: RealAgentsHarness) -> None:
    owner = await harness.context("t1", "session", "owner")
    agent = await _agent(harness, owner)
    for host in ("Mistral.AI", "mistral.ai.", "10.0.0.1"):
        assert (
            await _code(harness.service.revoke_host_grant(owner, agent, host))
            == "request.validation"
        ), host


def test_listed_hosts_keeps_frozen_first_drops_repeats_and_cuts_at_64() -> None:
    """Review focus 3: no duplicate, frozen hosts first, cut at the broker's 64 routes, so a box
    start never fails on its route count."""
    assert MAX_LISTED_HOSTS == 64
    assert listed_hosts(("a.test", "b.test"), ("b.test", "c.test")) == (
        "a.test",
        "b.test",
        "c.test",
    )
    allowed = tuple(f"a{n}.test" for n in range(50))
    granted = tuple(f"g{n}.test" for n in range(20))
    hosts = listed_hosts(allowed, granted)
    assert len(hosts) == 64
    assert hosts[:50] == allowed
    assert hosts[50:] == granted[:14]


async def test_a_grant_for_the_installations_own_name_is_refused(
    harness: RealAgentsHarness,
) -> None:
    """A grant gets the check every published host gets: the installation's own service names,
    and any name under them, are never a site an agent may open (spec: platform addresses stay
    refused in every mode)."""
    owner = await harness.context("t1", "session", "owner")
    agent = await _agent(harness, owner)
    for host in ("platform.example.net", "api.platform.example.net"):
        assert (
            await _code(harness.service.add_host_grant(owner, _grant(agent, host)))
            == "request.validation"
        ), host
    assert _rows(harness) == []
