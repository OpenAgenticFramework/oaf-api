# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Who reaches an agent's draft: a person who may edit or test the agent.

A person who may only use it (``agent.read`` and ``agent.run``, neither ``agent.edit`` nor
``agent.test``) sees its published content through ``getAgent`` and ``listAgents``, never an
agent that has not been published, and is refused every read of what the draft holds: its saved
tests and their results, its knowledge, a test snapshot, a copy and the approval view."""

import json
import uuid
from collections.abc import Sequence

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import TargetRef
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import to_uuid
from oaf_kernel.pagination import PageParams

from oaf_api.m06_agents.service import _NAMING_CONNECTION, _listing
from oaf_api.m06_agents.types import AgentDraftChange, StartAgentTestRunRequest
from tests.m06.harness import RealAgentsHarness
from tests.m06.knowledge_support import KnowledgeKit
from tests.m06.test_agent_tests import _draft, _says
from tests.m06.test_agents import _assistant, _serving

LIVE = "answer yes"  # the prompt ``_draft`` writes, and so the published one
DRAFT = "unpublished prompt"
USE = ("agent.read", "agent.run")
EDIT = ("agent.read", "agent.edit")
TEST = ("agent.read", "agent.test")


async def _code(awaitable: object) -> str | None:
    try:
        await awaitable  # type: ignore[misc]
    except ApiError as exc:
        return exc.code
    return None


async def _person(
    harness: RealAgentsHarness,
    agent_ids: Sequence[str],
    actions: Sequence[str],
    role: str = "operator",
) -> TenantContext:
    """A member with ``role`` and a share of each agent for ``actions``."""
    ctx = await harness.context("t1", "session", role)
    for agent_id in agent_ids:
        await harness.m01.share(TargetRef(kind="agent", id=agent_id), ctx.actor.id, list(actions))
    return ctx


async def _edit(harness: RealAgentsHarness, ctx: TenantContext, agent: str, **fields: str) -> None:
    revision = (await harness.service.get_agent(ctx, agent)).revision
    await harness.service.update_agent_draft(ctx, agent, revision, AgentDraftChange(**fields))


async def _published(harness: RealAgentsHarness, ctx: TenantContext, name: str = "Live") -> str:
    """An agent published with ``LIVE`` as its prompt and ``name``, whose draft then moved on to
    ``DRAFT`` and ``name + " (draft)"``."""
    agent = await _draft(harness, ctx, name)
    revision = (await harness.service.get_agent(ctx, agent)).revision
    await harness.service.publish_agent(ctx, agent, revision)
    await _edit(harness, ctx, agent, prompt=DRAFT, name=f"{name} (draft)")
    return agent


async def test_use_only_get_agent_answers_the_published_content(
    harness: RealAgentsHarness,
) -> None:
    builder = await harness.context("t1", "session", "builder")
    agent = await _published(harness, builder)
    user = await _person(harness, [agent], USE)

    shown = await harness.service.get_agent(user, agent)
    assert (shown.prompt, shown.name) == (LIVE, "Live")
    assert (shown.unpublished_changes, shown.lock) == (False, None)
    assert (shown.state, shown.current_version) == ("published", 1)

    # The controls: whoever may edit or test the agent reads its draft.
    for actions in (EDIT, TEST):
        person = await _person(harness, [agent], actions, role="builder")
        draft = await harness.service.get_agent(person, agent)
        assert (draft.prompt, draft.unpublished_changes) == (DRAFT, True)


async def test_use_only_sees_the_last_live_version_of_a_stopped_agent(
    harness: RealAgentsHarness,
) -> None:
    builder = await harness.context("t1", "session", "builder")
    agent = await _published(harness, builder)
    await harness.service.stop_agent(builder, agent)
    user = await _person(harness, [agent], USE)
    shown = await harness.service.get_agent(user, agent)
    assert (shown.state, shown.prompt, shown.last_live_version) == ("draft", LIVE, 1)


async def test_use_only_never_published_agent_is_not_found_and_not_listed(
    harness: RealAgentsHarness,
) -> None:
    builder = await harness.context("t1", "session", "builder")
    live = await _published(harness, builder)
    never = await _draft(harness, builder, "Never")
    user = await _person(harness, [live, never], USE)

    assert await _code(harness.service.get_agent(user, never)) == "agent.not_found"
    page = await harness.service.list_agents(user, None, None, PageParams(limit=50))
    assert [(a.id, a.name, a.unpublished_changes) for a in page.items] == [(live, "Live", False)]

    # The control: an editor lists both, with the draft's name and its unpublished changes.
    editor = await _person(harness, [live, never], EDIT, role="builder")
    page = await harness.service.list_agents(editor, None, None, PageParams(limit=50))
    assert [(a.id, a.name, a.unpublished_changes) for a in page.items] == [
        (live, "Live (draft)", True),
        (never, "Never", False),
    ]


async def test_the_assistants_run_shows_the_draft_only_to_a_user_who_may_see_it(
    harness: RealAgentsHarness,
) -> None:
    from oaf_kernel.contracts.m15_assistant import ASSISTANT_ALLOWED_OPERATIONS

    from oaf_api.m06_agents.service import OPERATION_ACTIONS, USER_READS

    harness.m01.registry.declare_operations(OPERATION_ACTIONS)
    harness.m01.registry.declare_user_reads(USER_READS)
    builder = await harness.context("t1", "session", "builder")
    agent = await _published(harness, builder)
    user = await _person(harness, [agent], USE)

    theirs = await _assistant(harness, user, ASSISTANT_ALLOWED_OPERATIONS)
    shown = await _serving("getAgent", harness.service.get_agent(theirs, agent))  # type: ignore[arg-type]
    assert shown.prompt == LIVE  # type: ignore[attr-defined]
    mine = await _assistant(harness, builder, ASSISTANT_ALLOWED_OPERATIONS)
    draft = await _serving("getAgent", harness.service.get_agent(mine, agent))  # type: ignore[arg-type]
    assert draft.prompt == DRAFT  # type: ignore[attr-defined]


async def test_use_only_is_refused_the_drafts_tests_and_results(
    harness: RealAgentsHarness,
) -> None:
    builder = await harness.context("t1", "session", "builder")
    agent = await _published(harness, builder)
    await harness.tests.create_test(builder, agent, _says("yes"))
    user = await _person(harness, [agent], USE)
    tester = await _person(harness, [agent], TEST, role="builder")
    stranger = await harness.context("t1", "session", "builder")

    for listing in (harness.tests.list_tests, harness.tests.list_results):
        assert await _code(listing(user, agent, PageParams())) == "auth.forbidden"
        assert await _code(listing(stranger, agent, PageParams())) == "agent.not_found"
        assert await _code(listing(tester, agent, PageParams())) is None  # the control
    started = harness.tests.start_test_run(user, agent, StartAgentTestRunRequest(input={}))
    assert await _code(started) == "auth.forbidden"


async def test_use_only_is_refused_a_test_snapshot(harness: RealAgentsHarness) -> None:
    builder = await harness.context("t1", "session", "builder")
    agent = await _published(harness, builder)
    snapshot = await harness.service.freeze_draft_for_test(builder, agent)
    user = await _person(harness, [agent], USE)
    refused = harness.service.get_test_snapshot(user, snapshot)
    assert await _code(refused) == "agent.version_not_found"
    for actions in (EDIT, TEST):  # the controls
        person = await _person(harness, [agent], actions, role="builder")
        frozen = await harness.service.get_test_snapshot(person, snapshot)
        assert frozen.configuration.prompt == DRAFT


async def test_use_only_builder_cannot_copy_the_draft(harness: RealAgentsHarness) -> None:
    builder = await harness.context("t1", "session", "builder")
    agent = await _published(harness, builder)
    user = await _person(harness, [agent], USE, role="builder")
    assert await _code(harness.service.copy_agent(user, agent, "Mine")) == "auth.forbidden"
    editor = await _person(harness, [agent], EDIT, role="builder")
    copy = await harness.service.copy_agent(editor, agent, "Theirs")  # the control
    assert (await harness.service.get_agent(editor, copy.id)).prompt == DRAFT


async def test_use_only_is_refused_the_approval_view(harness: RealAgentsHarness) -> None:
    builder = await harness.context("t1", "session", "builder")
    agent = await _published(harness, builder)
    revision = (await harness.service.get_agent(builder, agent)).revision
    user = await _person(harness, [agent], USE)
    refused = harness.service.approval_view(user, agent, revision)
    assert await _code(refused) == "auth.forbidden"
    assert await _code(harness.service.approval_view(builder, agent, revision)) is None


async def test_use_only_is_refused_the_drafts_knowledge(harness: RealAgentsHarness) -> None:
    kit = KnowledgeKit(harness)
    owner = await kit.owner()
    agent, kset, _ = await kit.ready_set(owner, ["draft only text"])
    user = await _person(harness, [agent], USE)
    editor = await _person(harness, [agent], EDIT, role="builder")

    assert await _code(kit.knowledge.get_agent_knowledge(user, agent)) == "auth.forbidden"
    assert (await kit.knowledge.get_agent_knowledge(editor, agent)).sources  # the control
    search = kit.knowledge.search(user, kset, "draft", None, 3, 100)
    assert await _code(search) == "auth.forbidden"
    assert await _code(kit.knowledge.search(editor, kset, "draft", None, 3, 100)) is None


def _set_avatar(harness: RealAgentsHarness, agent: str) -> None:
    """A new avatar on the draft, written straight to its row (the avatar route needs a file)."""
    harness.su.execute(
        "UPDATE m06_agents.agents SET avatar_file_id = %s WHERE id = %s",
        (uuid.uuid4(), to_uuid(agent, "agt")),
    )


#: Not content of either side, plus ``fallback``: a draft's ``use_tenant`` is resolved to the
#: tenant's order at publish, so the published version shows that order.
_NOT_CONTENT = {"revision", "updated_at", "lock", "unpublished_changes", "fallback"}


async def test_use_only_get_agent_shows_no_draft_field(harness: RealAgentsHarness) -> None:
    """Field by field: after the draft moves on in every way, the use-only view is still the
    agent as it was published."""
    builder = await harness.context("t1", "session", "builder")
    agent = await _draft(harness, builder, "Live")
    revision = (await harness.service.get_agent(builder, agent)).revision
    await harness.service.publish_agent(builder, agent, revision)
    at_publish = (await harness.service.get_agent(builder, agent)).model_dump(exclude=_NOT_CONTENT)
    await _edit(
        harness,
        builder,
        agent,
        name="Renamed",
        prompt=DRAFT,
        role="draft role",
        purpose="draft purpose",
        guidelines="draft guidelines",
        background_knowledge="draft background",
    )
    _set_avatar(harness, agent)
    user = await _person(harness, [agent], USE)

    shown = (await harness.service.get_agent(user, agent)).model_dump(exclude=_NOT_CONTENT)
    assert {k: (v, at_publish.get(k)) for k, v in shown.items() if v != at_publish.get(k)} == {}
    assert shown.keys() == at_publish.keys()


async def test_use_only_lists_and_searches_by_the_published_name_and_avatar(
    harness: RealAgentsHarness,
) -> None:
    builder = await harness.context("t1", "session", "builder")
    live = await _published(harness, builder)
    stopped = await _published(harness, builder, "Halted")
    await harness.service.stop_agent(builder, stopped)
    for agent in (live, stopped):
        _set_avatar(harness, agent)
    user = await _person(harness, [live, stopped], USE)

    async def listed(ctx: TenantContext, q: str | None) -> list[tuple[str, str, str | None]]:
        page = await harness.service.list_agents(ctx, None, q, PageParams(limit=50))
        return [(a.id, a.name, a.avatar_file_id) for a in page.items]

    assert await listed(user, None) == [(live, "Live", None), (stopped, "Halted", None)]
    assert await listed(user, "draft") == []  # only the drafts' names say "draft"
    assert await listed(user, "halt") == [(stopped, "Halted", None)]

    editor = await _person(harness, [live, stopped], EDIT, role="builder")  # the control
    assert [name for _, name, _ in await listed(editor, "draft")] == [
        "Live (draft)",
        "Halted (draft)",
    ]
    assert await listed(editor, "halt") == await listed(editor, "Halted (draft)")


@pytest.mark.parametrize("q", [None, "live"])
async def test_list_reads_the_shown_version_once_per_agent(
    harness: RealAgentsHarness, q: str | None
) -> None:
    """``listAgents``'s statement, with and without ``q``, reads ``agent_versions`` once per agent
    row: the planner must not push the search filter, with its own copy of the shown version's
    lookup, into the listed rows, and the live version is that same read."""
    builder = await harness.context("t1", "session", "builder")
    await _published(harness, builder)
    statement = _listing(" WHERE state <> 'deleted'", q is not None)
    plan = [
        r[0]
        for r in harness.su.execute(
            "EXPLAIN (COSTS OFF) "
            + statement.replace(":q", "%(q)s").replace(":limit", "%(limit)s"),
            {"q": f"%{q}%", "limit": 51},
        ).fetchall()
    ]
    assert sum("agent_versions" in line for line in plan) == 1, plan


async def test_the_assistants_run_shows_the_approval_view_only_to_a_user_who_may_see_it(
    harness: RealAgentsHarness,
) -> None:
    """M9's ``approval_view`` under the assistant's run, as its listener serves it: the confirmed
    read of ``createPendingAction`` on the agent. The draft is shown only when the run's user may
    edit or test the agent."""
    from oaf_kernel.contracts.m01_identity import serving_confirmed_read
    from oaf_kernel.contracts.m15_assistant import ASSISTANT_ALLOWED_OPERATIONS

    from oaf_api.app import served_operation_reads

    harness.m01.registry.declare_operation_reads(served_operation_reads())
    builder = await harness.context("t1", "session", "builder")
    agent = await _published(harness, builder)
    revision = (await harness.service.get_agent(builder, agent)).revision
    user = await _person(harness, [agent], USE)

    async def view(person: TenantContext) -> str | None:
        run = await _assistant(harness, person, ASSISTANT_ALLOWED_OPERATIONS)
        with serving_confirmed_read("createPendingAction", TargetRef(kind="agent", id=agent)):
            return await _code(harness.service.approval_view(run, agent, revision))  # type: ignore[arg-type]

    assert await view(user) == "auth.forbidden"
    assert await view(builder) is None  # the control


def _draft_connections(harness: RealAgentsHarness, agent: str, *connections: str) -> None:
    """The draft's connections, written straight to its row: which connections a draft may name
    is M5's subject (``check_bindable``); what is read back here is M6's."""
    harness.su.execute(
        "UPDATE m06_agents.agents SET bound_connection_ids = %s::jsonb WHERE id = %s",
        (json.dumps(list(connections)), to_uuid(agent, "agt")),
    )


async def _published_naming(harness: RealAgentsHarness, ctx: TenantContext) -> tuple[str, str, str]:
    """``_published``'s agent, its published version binding ``live`` and its draft then naming
    ``draft`` as well: ``(agent, draft, live)``."""
    live, draft = harness.connections.add(), harness.connections.add()
    agent = await _draft(harness, ctx, "Live")
    _draft_connections(harness, agent, live)
    revision = (await harness.service.get_agent(ctx, agent)).revision
    await harness.service.publish_agent(ctx, agent, revision)
    await _edit(harness, ctx, agent, prompt=DRAFT, name="Live (draft)")
    _draft_connections(harness, agent, draft, live)
    return agent, draft, live


async def test_use_only_used_by_follows_the_shown_version(harness: RealAgentsHarness) -> None:
    """``getConnection``'s ``used_by`` (``agents_naming_connection``): a person who may only use
    the agent sees it only where its shown version names the connection, under that version's
    name; its draft's connections and name are not told, not even as a count."""
    builder = await harness.context("t1", "session", "builder")
    agent, draft_conn, live_conn = await _published_naming(harness, builder)
    user = await _person(harness, [agent], USE)
    editor = await _person(harness, [agent], EDIT, role="builder")
    tester = await _person(harness, [agent], TEST, role="builder")
    users = harness.service.agents_naming_connection

    assert await users(user, draft_conn) == ([], 0)
    assert await users(user, live_conn) == ([(agent, "Live")], 0)
    # The controls: whoever may edit or test it sees the draft's connections and name.
    for person in (editor, tester, builder):
        for conn in (draft_conn, live_conn):
            assert await users(person, conn) == ([(agent, "Live (draft)")], 0)
    # Another workspace sees nothing, not even a count.
    other = await harness.context("t2", "session", "owner")
    for conn in (draft_conn, live_conn):
        assert await users(other, conn) == ([], 0)

    # Stopped: the version that was live is still the one shown.
    await harness.service.stop_agent(builder, agent)
    assert await users(user, live_conn) == ([(agent, "Live")], 0)
    assert await users(user, draft_conn) == ([], 0)
    assert await users(editor, draft_conn) == ([(agent, "Live (draft)")], 0)


async def test_used_by_counts_an_unreadable_agent_by_its_draft_or_live_use(
    harness: RealAgentsHarness,
) -> None:
    """The count for a person who may not read the agent at all is today's: draft or live."""
    builder = await harness.context("t1", "session", "builder")
    _, draft_conn, live_conn = await _published_naming(harness, builder)
    stranger = await harness.context("t1", "session", "builder")
    for conn in (draft_conn, live_conn):
        assert await harness.service.agents_naming_connection(stranger, conn) == ([], 1)


async def test_used_by_reads_the_shown_version_once_per_agent(harness: RealAgentsHarness) -> None:
    """``agents_naming_connection``'s statement reads ``agent_versions`` once per agent row: the
    planner must not copy the shown version's lookup into each expression that reads it."""
    builder = await harness.context("t1", "session", "builder")
    _, _, live_conn = await _published_naming(harness, builder)
    statement = _NAMING_CONNECTION.text.replace(":c", "%(c)s")
    plan = [
        r[0]
        for r in harness.su.execute(
            "EXPLAIN (COSTS OFF) " + statement,
            {"c": live_conn},
        ).fetchall()
    ]
    assert sum("agent_versions" in line for line in plan) == 1, plan
