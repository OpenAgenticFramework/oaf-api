# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``listAgents`` pages over the agents the caller may read, and nothing it answers depends on an
agent the caller may not (oaf-api#131): not the items, not whether there is a cursor, not what the
cursor says."""

import base64
import json
from typing import Any

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import Target, TargetRef
from oaf_kernel.ids import to_uuid
from oaf_kernel.pagination import MAX_LIMIT, PageParams, encode_cursor

from oaf_api.m06_agents import service
from tests.m06.harness import RealAgentsHarness
from tests.m06.test_agent_tests import _draft
from tests.m06.test_agents import _assistant, _serving

READ = ("agent.read",)


async def _live(h: RealAgentsHarness, owner: TenantContext, name: str) -> str:
    agent_id = await _draft(h, owner, name)
    await h.service.publish_agent(
        owner, agent_id, (await h.service.get_agent(owner, agent_id)).revision
    )
    return agent_id


def _made_at(h: RealAgentsHarness, agent_id: str, second: int) -> None:
    """Place the agent in the list order."""
    h.su.execute(
        "UPDATE m06_agents.agents SET created_at = '2026-01-01T00:00:00Z'::timestamptz "
        "+ make_interval(secs => %s) WHERE id = %s",
        (second, to_uuid(agent_id, "agt")),
    )


async def _pages(
    h: RealAgentsHarness, ctx: TenantContext, limit: int = 1, **filters: Any
) -> list[tuple[list[str], str | None]]:
    """Every page, as its ids and its cursor, following the cursors to the end."""
    state, q = filters.pop("state", None), filters.pop("q", None)
    pages: list[tuple[list[str], str | None]] = []
    cursor: str | None = None
    for _ in range(30):
        page = await h.service.list_agents(
            ctx, state, q, PageParams(limit=limit, cursor=cursor), **filters
        )
        cursor = page.next_cursor
        pages.append(([a.id for a in page.items], cursor))
        if cursor is None:
            return pages
    raise AssertionError("the cursors never end")


async def test_a_hidden_agent_changes_no_page_and_no_cursor(harness: RealAgentsHarness) -> None:
    """A viewer paging one at a time sees the same pages, cursors included, before and after
    another person makes agents the viewer cannot read, before, between and after its own. One of
    them is shared with it and never published, which it may not see either."""
    owner = await harness.context("t1", "session", "owner")
    viewer = await harness.context("t1", "session", "viewer")
    shared = [await _live(harness, owner, f"Bot {i}") for i in range(2)]
    for i, agent_id in enumerate(shared):
        _made_at(harness, agent_id, 10 * (i + 1))
        harness.share_agent(viewer, agent_id)

    filters: list[dict[str, Any]] = [
        {},
        {"q": "bot"},
        {"created_by": owner.actor.id},
        {"created_by": owner.actor.id, "state": "published"},
        {"created_by": owner.actor.id, "state": "draft"},
    ]
    before = [await _pages(harness, viewer, **dict(f)) for f in filters]

    hidden = []
    for second in (5, 15, 16, 25):
        hidden.append(await _live(harness, owner, f"Bot hidden {second}"))
        _made_at(harness, hidden[-1], second)
    never = (await harness.service.create_agent(owner, "Bot never published", None)).id
    _made_at(harness, never, 17)
    harness.share_agent(viewer, never)

    assert [await _pages(harness, viewer, **dict(f)) for f in filters] == before
    for pages in before[:4]:
        assert [ids for ids, _ in pages] == [[shared[0]], [shared[1]]]
        raw = pages[0][1]
        assert raw is not None
        position = json.loads(base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)))["p"]
        assert position["id"] == str(to_uuid(shared[0], "agt"))
    assert before[4] == [([], None)]
    # The control: the owner's pages do hold them.
    everything = await _pages(harness, owner)
    assert {i for ids, _ in everything for i in ids} == {*shared, *hidden, never}


async def test_hidden_agents_cost_a_page_nothing(
    harness: RealAgentsHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """M1 decides at most ``limit + 1`` rows for a page however many agents are hidden from the
    caller, and the caller's agent behind them is on the first page."""
    monkeypatch.setattr(service, "_LIST_SCAN", 3)
    ana = await harness.context("t1", "session", "builder")
    bea = await harness.context("t1", "session", "builder")
    for i in range(8):
        await harness.service.create_agent(ana, f"ana {i}", None)
    mine = (await harness.service.create_agent(bea, "bea", None)).id
    decided: list[int] = []
    authorizer = harness.service._authorizer
    filter_authorized = authorizer.filter_authorized

    async def counting(ctx: Any, action: str, targets: Any) -> Any:
        decided.append(len(targets))
        return await filter_authorized(ctx, action, targets)

    monkeypatch.setattr(authorizer, "filter_authorized", counting)
    assert await _pages(harness, bea) == [([mine], None)]
    assert max(decided) == 1


def test_one_page_reads_at_most_one_maximum_page_of_rows() -> None:
    assert service._LIST_SCAN == MAX_LIMIT + 1


async def test_versions_that_cannot_be_read_back_are_read_past_up_to_the_bound(
    harness: RealAgentsHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A shown version that cannot be read back is not listed and does not shorten a page. Past
    ``_LIST_SCAN`` such rows the page is short and its cursor still leads to the rest."""
    owner = await harness.context("t1", "session", "owner")
    viewer = await harness.context("t1", "session", "viewer")
    made = [await _live(harness, owner, f"Bot {i}") for i in range(5)]
    for agent_id in made:
        harness.share_agent(viewer, agent_id)
    harness.su.execute("SET session_replication_role = replica")
    harness.su.execute(
        "UPDATE m06_agents.agent_versions SET definition = '{}'::jsonb WHERE agent_id = ANY(%s)",
        ([to_uuid(a, "agt") for a in made[:4]],),
    )
    harness.su.execute("SET session_replication_role = DEFAULT")

    assert await _pages(harness, viewer) == [([made[4]], None)]
    monkeypatch.setattr(service, "_LIST_SCAN", 3)
    pages = await _pages(harness, viewer)
    assert [ids for ids, _ in pages] == [[], [made[4]]]


async def test_a_cursor_from_before_still_pages(harness: RealAgentsHarness) -> None:
    """A cursor issued before oaf-api#131 may stand on a hidden agent: it is accepted and leads to
    the caller's next one."""
    ana = await harness.context("t1", "session", "builder")
    bea = await harness.context("t1", "session", "builder")
    ids = [(await harness.service.create_agent(who, "x", None)).id for who in (bea, ana, ana, bea)]
    row = harness.su.execute(
        "SELECT created_at, id FROM m06_agents.agents WHERE id = %s", (to_uuid(ids[1], "agt"),)
    ).fetchone()
    assert row is not None
    old = encode_cursor({"at": row[0].isoformat(), "id": str(row[1])}, bea)
    page = await harness.service.list_agents(bea, None, None, PageParams(limit=1, cursor=old))
    assert ([a.id for a in page.items], page.next_cursor) == ([ids[3]], None)


async def test_reach_names_what_filter_authorized_admits(harness: RealAgentsHarness) -> None:
    """M1's ``reach`` and its per-target decision agree for each action the list asks about, by
    role, credential kind, direct and team shares, and for a suspended workspace."""
    owner = await harness.context("t1", "session", "owner")
    people = {
        role: await harness.context("t1", "session", role)  # type: ignore[arg-type]
        for role in ("admin", "builder", "operator", "viewer")
    }
    made = [(await harness.service.create_agent(owner, f"o{i}", None)).id for i in range(6)]
    made.append((await harness.service.create_agent(people["builder"], "b", None)).id)
    team = await harness.m01.team("t1", "Team", [])
    for who in ("builder", "operator", "viewer"):
        harness.su.execute(
            "INSERT INTO m01_identity.team_members (tenant_id, team_id, membership_id) "
            "SELECT tenant_id, %s, id FROM oaf.memberships "
            "WHERE user_id = %s AND tenant_id = %s",
            (
                to_uuid(team, "team"),
                to_uuid(people[who].actor.id, "usr"),
                to_uuid(owner.tenant_id, "ten"),
            ),
        )
        for agent_id, actions in (
            (made[0], ["agent.read"]),
            (made[1], ["agent.read", "agent.edit"]),
            (made[2], ["agent.test"]),
        ):
            ref = TargetRef(kind="agent", id=agent_id)
            await harness.m01.share(ref, people[who].actor.id, actions)
    await harness.m01.share(TargetRef(kind="agent", id=made[3]), team, ["agent.read", "agent.edit"])

    credentials = {
        "owner": owner,
        **people,
        "delegation": await harness.context("t1", "delegation"),
        "api_key": await harness.context("t1", "api_key", "builder"),
        "job": await harness.context("t1", "job"),
    }
    authorizer: Any = harness.service._authorizer

    async def compare() -> dict[tuple[str, str], int]:
        sizes: dict[tuple[str, str], int] = {}
        for name, ctx in credentials.items():
            for action in ("agent.read", "agent.edit", "agent.test"):
                targets = [Target(ref=TargetRef(kind="agent", id=i)) for i in made]
                one_by_one = {
                    t.ref.id for t in await authorizer.filter_authorized(ctx, action, targets)
                }
                reached = await authorizer.reach(ctx, action, "agent")
                assert (set(made) if reached is None else reached) == one_by_one, (name, action)
                sizes[name, action] = len(one_by_one)
        return sizes

    sizes = await compare()
    assert sizes["admin", "agent.edit"] == 7 and sizes["viewer", "agent.read"] == 3
    assert (sizes["builder", "agent.read"], sizes["builder", "agent.edit"]) == (4, 3)
    await harness.m01.set_tenant("t1", state="suspended")
    sizes = await compare()
    assert (sizes["owner", "agent.read"], sizes["owner", "agent.edit"]) == (7, 0)
    assert sizes["builder", "agent.read"] == 0


async def test_the_assistants_run_lists_its_users_agents_only(harness: RealAgentsHarness) -> None:
    from oaf_kernel.contracts.m15_assistant import ASSISTANT_ALLOWED_OPERATIONS

    harness.m01.registry.declare_operations(service.OPERATION_ACTIONS)
    harness.m01.registry.declare_user_reads(service.USER_READS)
    ana = await harness.context("t1", "session", "builder")
    bea = await harness.context("t1", "session", "builder")
    mine = (await harness.service.create_agent(bea, "bea", None)).id
    await harness.service.create_agent(ana, "ana", None)
    run: Any = await _assistant(harness, bea, ASSISTANT_ALLOWED_OPERATIONS)
    assert await _serving("listAgents", _pages(harness, run)) == [([mine], None)]
