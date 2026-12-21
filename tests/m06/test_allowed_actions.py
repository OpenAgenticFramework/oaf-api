# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``Agent.allowed_actions``: what ``getAgent`` tells the caller it may do with the agent.

Each answer must be the decision the operation itself makes, so every case below checks the list
against the operations: an action listed is admitted by its operation's permission check, an
action left out is refused by it. ``draft`` agrees with what ``getAgent`` and ``listAgents`` show
(the draft or the published content)."""

from oaf_kernel.context import TenantContext
from oaf_kernel.ids import to_uuid
from oaf_kernel.pagination import PageParams

from oaf_api.m06_agents.types import AGENT_ACTIONS, StartAgentTestRunRequest
from tests.m06.harness import RealAgentsHarness
from tests.m06.test_agent_tests import _draft
from tests.m06.test_agents import _assistant, _serving
from tests.m06.test_draft_access import DRAFT, EDIT, LIVE, TEST, USE, _code, _person, _published
from tests.m06.test_routes_http import _http

EVERYTHING = list(AGENT_ACTIONS)


async def _allowed(harness: RealAgentsHarness, ctx: TenantContext, agent: str) -> list[str]:
    return list(await harness.service.allowed_actions(ctx, agent))


async def _agrees(harness: RealAgentsHarness, ctx: TenantContext, agent: str) -> list[str]:
    """``allowed_actions`` for ``ctx``, after checking it against the operations that leave the
    agent as it is: the draft or the published content from ``getAgent`` and ``listAgents``
    (``draft``), and the refusals of a copy, a test run, a publish, a stop and a delete for each
    action left out (each refused before it changes anything)."""
    allowed = await _allowed(harness, ctx, agent)
    shown = await harness.service.get_agent(ctx, agent)
    assert (shown.prompt == DRAFT) == ("draft" in allowed)
    page = await harness.service.list_agents(ctx, None, None, PageParams(limit=50))
    listed = {a.id: a.name for a in page.items}
    assert listed[agent].endswith("(draft)") == ("draft" in allowed)
    refusals = {
        "copy": lambda: harness.service.copy_agent(ctx, agent, "Copy"),
        "test": lambda: harness.tests.start_test_run(
            ctx, agent, StartAgentTestRunRequest(input={})
        ),
        "publish": lambda: harness.service.publish_agent(ctx, agent, shown.revision),
        "stop": lambda: harness.service.stop_agent(ctx, agent),
        "delete": lambda: harness.service.delete_agent(ctx, agent),
    }
    for action, call in refusals.items():
        if action not in allowed:
            assert await _code(call()) == "auth.forbidden", action
    return allowed


async def test_the_creator_and_the_tenant_owner_may_do_everything(
    harness: RealAgentsHarness,
) -> None:
    builder = await harness.context("t1", "session", "builder")
    agent = await _published(harness, builder)
    owner = await harness.context("t1", "session", "owner")
    assert await _agrees(harness, builder, agent) == EVERYTHING
    assert await _agrees(harness, owner, agent) == EVERYTHING
    # The answer is a permission, not the agent's state: a draft never published lists the same.
    never = await _draft(harness, builder, "Never")
    assert await _allowed(harness, builder, never) == EVERYTHING


async def test_edit_only_and_test_only_shares(harness: RealAgentsHarness) -> None:
    builder = await harness.context("t1", "session", "builder")
    agent = await _published(harness, builder)
    editor = await _person(harness, [agent], EDIT, role="builder")
    tester = await _person(harness, [agent], TEST, role="builder")
    assert await _agrees(harness, editor, agent) == ["edit", "draft", "copy"]
    assert await _agrees(harness, tester, agent) == ["test", "draft", "copy"]
    # ``copy`` listed means copyAgent admits it.
    assert (await harness.service.copy_agent(editor, agent, "Mine")).prompt == DRAFT


async def test_use_only_may_run_and_nothing_else(harness: RealAgentsHarness) -> None:
    """The case oaf-ui guessed from the role: a builder with a use share may not copy."""
    builder = await harness.context("t1", "session", "builder")
    agent = await _published(harness, builder)
    for role in ("operator", "builder"):
        user = await _person(harness, [agent], USE, role=role)
        assert await _agrees(harness, user, agent) == ["run"]
        assert (await harness.service.get_agent(user, agent)).prompt == LIVE


async def test_an_operator_is_held_to_its_role_whatever_is_shared(
    harness: RealAgentsHarness,
) -> None:
    """``agent.edit`` and ``agent.test`` need a builder: a share does not lift an operator."""
    builder = await harness.context("t1", "session", "builder")
    agent = await _published(harness, builder)
    operator = await _person(harness, [agent], ("agent.read", "agent.edit", "agent.test"))
    assert await _agrees(harness, operator, agent) == []
    runner = await _person(harness, [agent], (*EDIT, "agent.test", "agent.run"))
    assert await _agrees(harness, runner, agent) == ["run"]


async def test_the_assistants_run_answers_its_users_rights_its_kinds_allow(
    harness: RealAgentsHarness,
) -> None:
    """The assistant's run is answered with its user's rights, as its sight of the draft is
    (``draft_access``), and only for operations that admit a run credential: it may edit, test
    and publish (with the person's confirmation), never copy, stop, delete or start a run."""
    from oaf_kernel.contracts.m15_assistant import ASSISTANT_ALLOWED_OPERATIONS

    from oaf_api.m06_agents.service import OPERATION_ACTIONS, USER_READS

    harness.m01.registry.declare_operations(OPERATION_ACTIONS)
    harness.m01.registry.declare_user_reads(USER_READS)
    builder = await harness.context("t1", "session", "builder")
    agent = await _published(harness, builder)
    user = await _person(harness, [agent], USE)

    async def answer(person: TenantContext) -> tuple[list[str], str]:
        run = await _assistant(harness, person, ASSISTANT_ALLOWED_OPERATIONS)
        allowed = await _serving("getAgent", harness.service.allowed_actions(run, agent))  # type: ignore[arg-type]
        shown = await _serving("getAgent", harness.service.get_agent(run, agent))  # type: ignore[arg-type]
        return list(allowed), shown.prompt  # type: ignore[arg-type, attr-defined]

    assert await answer(builder) == (["edit", "test", "draft", "publish"], DRAFT)
    assert await answer(user) == ([], LIVE)


async def test_getagent_answers_the_list_and_writes_do_not(harness: RealAgentsHarness) -> None:
    """Over HTTP: ``getAgent`` carries ``allowed_actions``; a 304 carries no body; the other
    operations that answer an ``Agent`` leave it ``null``."""
    builder = await harness.context("t1", "session", "builder")
    agent = await _published(harness, builder)
    user = await _person(harness, [agent], USE)
    async with _http(harness, builder) as http:
        first = await http.get(f"/v1/agents/{agent}")
        assert first.json()["allowed_actions"] == EVERYTHING
        polled = await http.get(
            f"/v1/agents/{agent}", headers={"If-None-Match": first.headers["etag"]}
        )
        assert (polled.status_code, polled.content) == (304, b"")
        created = await http.post("/v1/agents", json={"name": "New"})
        assert created.status_code == 201 and created.json()["allowed_actions"] is None
    async with _http(harness, user) as http:
        assert (await http.get(f"/v1/agents/{agent}")).json()["allowed_actions"] == ["run"]


async def test_a_suspended_tenant_and_a_restore_session_allow_nothing(
    harness: RealAgentsHarness,
) -> None:
    """Both admit reads only, and only for owners: an owner gets the published view, an agent
    never published is hidden, and nothing is allowed."""
    builder = await harness.context("t1", "session", "builder")
    agent = await _published(harness, builder)
    never = await _draft(harness, builder, "Never")
    owner = await harness.context("t1", "session", "owner")

    await harness.m01.set_tenant("t1", state="suspended")
    assert await _agrees(harness, owner, agent) == []
    assert await _code(harness.service.get_agent(owner, never)) == "agent.not_found"
    await harness.m01.set_tenant("t1", state="active")
    assert await _allowed(harness, owner, agent) == EVERYTHING  # the control

    # Last, because it marks every session of the tenant: an owner's restore sign-in.
    harness.su.execute(
        "UPDATE oaf.credentials SET auth_method = 'restore' WHERE tenant_id = %s "
        "AND kind = 'session'",
        (to_uuid(owner.tenant_id, "ten"),),
    )
    assert await _agrees(harness, owner, agent) == []
    assert await _code(harness.service.get_agent(owner, never)) == "agent.not_found"
