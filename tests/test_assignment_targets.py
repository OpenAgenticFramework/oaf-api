# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``AgentWorkflowTargets``: the API layer's read of an assignment's target for
``listTargetConnections`` (OpenAgenticFramework#671 items 7 and 8). M6's and M8's reads are
stand-ins here; what is held is the mapping: what the draft and the live version name, and one
answer for every target the caller may not read."""

from types import SimpleNamespace
from typing import Any

import pytest
from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m05_tools import AssignmentTarget
from oaf_kernel.contracts.m06_agents import AgentEngineSettings
from oaf_kernel.errors import ApiError
from oaf_kernel.testing.m08_workflows import graph, node
from pydantic import SecretStr

from oaf_api.assignment_targets import AgentWorkflowTargets

CTX = TenantContext(
    tenant_id="ten_00000000000000000000000000000001",
    actor=Actor(kind="user", id="usr_00000000000000000000000000000001"),
    credential="session",
    credential_hash=SecretStr("not-a-credential"),
    source="ui",
    request_id="req_assignment_targets",
)


class Agents:
    def __init__(self, refusal: str | None = None, live: int | None = 2, git: Any = None) -> None:
        self.refusal = refusal
        self.live = live
        self.git = git
        self.versions: list[int] = []

    async def get_agent(self, ctx: TenantContext, agent_id: str) -> Any:
        if self.refusal is not None:
            raise ApiError(self.refusal, status=404)
        settings = AgentEngineSettings() if self.git is None else AgentEngineSettings(git=self.git)
        return SimpleNamespace(
            connections=["conn_draft"], current_version=self.live, engine_settings=settings
        )

    async def get_version(self, ctx: TenantContext, agent_id: str, version: int) -> Any:
        self.versions.append(version)
        return SimpleNamespace(definition=SimpleNamespace(bound_connection_ids=["conn_live"]))

    async def agents_naming_connection(
        self, ctx: TenantContext, connection_id: str
    ) -> tuple[list[tuple[str, str]], int]:
        return ([("agt_1", "Support")], 2) if connection_id == "conn_draft" else ([], 0)


class Workflows:
    def __init__(self, refusal: str | None = None, live: int | None = 3) -> None:
        self.refusal = refusal
        self.live = live
        self.versions: list[int] = []

    async def get_workflow(self, ctx: TenantContext, workflow_id: str) -> Any:
        if self.refusal is not None:
            raise ApiError(self.refusal, status=404)
        g = graph(
            ["trigger.webhook:hook", node("tool.call:call", connection_id="conn_step")],
            [("hook", "call")],
        )
        return SimpleNamespace(graph=g, published_version=self.live)

    async def get_version(self, ctx: TenantContext, workflow_id: str, version: int) -> Any:
        self.versions.append(version)
        return SimpleNamespace(frozen=SimpleNamespace(bound_connections=["conn_frozen"]))

    async def workflows_naming_connection(
        self, ctx: TenantContext, connection_id: str
    ) -> tuple[list[tuple[str, str]], int]:
        if self.refusal is not None:
            raise ApiError(self.refusal, status=503)
        if connection_id != "conn_draft":
            return [], 0
        return [("wf_1", "Nightly"), ("wf_2", "Weekly")], 1


AGENT = AssignmentTarget(target_kind="agent", target_id="agt_1")
WORKFLOW = AssignmentTarget(target_kind="workflow", target_id="wf_1")


async def test_the_draft_and_the_live_version_are_both_named() -> None:
    agents, workflows = Agents(), Workflows()
    targets = AgentWorkflowTargets(agents, workflows)
    assert await targets.named_connections(CTX, AGENT) == {"conn_draft", "conn_live"}
    assert await targets.named_connections(CTX, WORKFLOW) == {"conn_step", "conn_frozen"}
    assert (agents.versions, workflows.versions) == ([2], [3])


async def test_no_live_version_names_the_draft_alone() -> None:
    targets = AgentWorkflowTargets(Agents(live=None), Workflows(live=None))
    assert await targets.named_connections(CTX, AGENT) == {"conn_draft"}
    assert await targets.named_connections(CTX, WORKFLOW) == {"conn_step"}


@pytest.mark.parametrize(
    "refusal", ["agent.not_found", "workflow.not_found", "auth.forbidden", "request.bad_id"]
)
async def test_a_target_the_caller_may_not_read_is_one_answer(refusal: str) -> None:
    targets = AgentWorkflowTargets(Agents(refusal), Workflows(refusal))
    for target in (AGENT, WORKFLOW):
        with pytest.raises(ApiError) as refused:
            await targets.named_connections(CTX, target)
        assert (refused.value.code, refused.value.status, refused.value.details) == (
            "connection.assign_target_not_found",
            404,
            {},
        )


async def test_any_other_failure_passes_through() -> None:
    targets = AgentWorkflowTargets(Agents("platform.unavailable"), None)
    with pytest.raises(ApiError) as failed:
        await targets.named_connections(CTX, AGENT)
    assert failed.value.code == "platform.unavailable"
    with pytest.raises(ApiError) as unbound:
        await targets.named_connections(CTX, WORKFLOW)
    assert unbound.value.code == "platform.unavailable"


async def test_the_drafts_git_setting_names_its_connection() -> None:
    """A draft's ``git`` engine setting names a connection too, published or not."""
    git = {"connection_id": "conn_git", "base_ref": "main"}
    for live, expected in (
        (None, {"conn_draft", "conn_git"}),
        (2, {"conn_draft", "conn_git", "conn_live"}),
    ):
        targets = AgentWorkflowTargets(Agents(live=live, git=git), Workflows())
        assert await targets.named_connections(CTX, AGENT) == expected


async def test_a_git_setting_of_another_shape_names_nothing() -> None:
    for git in ({"base_ref": "main"}, {"connection_id": "", "base_ref": "main"}, "conn_x", 7):
        targets = AgentWorkflowTargets(Agents(live=None, git=git), Workflows())
        assert await targets.named_connections(CTX, AGENT) == {"conn_draft"}, git


# --- release 2: whether the caller may assign it (slice 1c) ------------------------------------


class Edits:
    """M1's ``authorize``: records what is asked, refuses ``agent.edit`` / ``workflow.edit`` on the
    targets named in ``refused`` with ``code``."""

    def __init__(self, refused: set[str] = frozenset(), code: str = "auth.forbidden") -> None:  # type: ignore[assignment]
        self.refused = refused
        self.code = code
        self.asked: list[tuple[str, str, str]] = []

    async def authorize(self, ctx: TenantContext, action: str, target: Any = None) -> None:
        self.asked.append((action, target.ref.kind, target.ref.id))
        if target.ref.id in self.refused:
            raise ApiError(self.code, status=403)


async def test_assignable_asks_m1_to_edit_the_target_it_read() -> None:
    edits = Edits()
    targets = AgentWorkflowTargets(Agents(), Workflows(), edits)
    for target in (AGENT, WORKFLOW):
        assert await targets.check_assignable(CTX, target) is None
    assert edits.asked == [("agent.edit", "agent", "agt_1"), ("workflow.edit", "workflow", "wf_1")]


async def test_one_who_may_read_and_not_edit_is_refused_assign_forbidden() -> None:
    edits = Edits(refused={"agt_1", "wf_1"})
    targets = AgentWorkflowTargets(Agents(), Workflows(), edits)
    for target in (AGENT, WORKFLOW):
        with pytest.raises(ApiError) as refused:
            await targets.check_assignable(CTX, target)
        assert (refused.value.code, refused.value.status, refused.value.details) == (
            "connection.assign_forbidden",
            403,
            {},
        )


@pytest.mark.parametrize("refusal", ["agent.not_found", "auth.forbidden", "request.bad_id"])
async def test_one_who_may_not_read_is_not_found_and_m1_is_not_asked_to_edit(
    refusal: str,
) -> None:
    edits = Edits()
    targets = AgentWorkflowTargets(Agents(refusal), Workflows(refusal), edits)
    for target in (AGENT, WORKFLOW):
        with pytest.raises(ApiError) as refused:
            await targets.check_assignable(CTX, target)
        assert refused.value.code == "connection.assign_target_not_found"
    assert edits.asked == []


async def test_any_other_failure_of_the_edit_passes_through() -> None:
    edits = Edits(refused={"agt_1"}, code="platform.unavailable")
    targets = AgentWorkflowTargets(Agents(), Workflows(), edits)
    with pytest.raises(ApiError) as failed:
        await targets.check_assignable(CTX, AGENT)
    assert failed.value.code == "platform.unavailable"
    with pytest.raises(ApiError) as unbound:
        await AgentWorkflowTargets(Agents(), Workflows()).check_assignable(CTX, AGENT)
    assert unbound.value.code == "platform.unavailable"


# --- what uses a connection (oaf-ui#138) ---------------------------------------------------------


async def test_connection_users_are_m6s_and_m8s_answers_by_id_and_name() -> None:
    """oaf-ui#138: ``getConnection``'s ``used_by`` is the two modules' own reads, mapped; what
    the caller may not read is one total, ``hidden``."""
    usage = await AgentWorkflowTargets(Agents(), Workflows()).connection_users(CTX, "conn_draft")
    assert usage.model_dump() == {
        "agents": [{"id": "agt_1", "name": "Support"}],
        "workflows": [{"id": "wf_1", "name": "Nightly"}, {"id": "wf_2", "name": "Weekly"}],
        "hidden": 3,
    }
    none = await AgentWorkflowTargets(Agents(), Workflows()).connection_users(CTX, "conn_other")
    assert none.model_dump() == {"agents": [], "workflows": [], "hidden": 0}


async def test_connection_users_never_answer_nothing_for_a_read_not_made() -> None:
    """Either module unbound is ``platform.unavailable``, and a module's failure passes
    through: an unread usage is never "used by nothing"."""
    with pytest.raises(ApiError) as caught:
        await AgentWorkflowTargets(Agents(), None).connection_users(CTX, "conn_draft")
    assert caught.value.code == "platform.unavailable"
    with pytest.raises(ApiError) as caught:
        await AgentWorkflowTargets(
            Agents(), Workflows(refusal="platform.unavailable")
        ).connection_users(CTX, "conn_draft")
    assert caught.value.code == "platform.unavailable"
