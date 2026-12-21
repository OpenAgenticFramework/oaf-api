# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``Agent.allowed_actions``'s shape and table, without a database (the decisions themselves are
in ``tests/m06/test_allowed_actions.py``)."""

import asyncio
from collections.abc import Sequence
from typing import get_args

from oaf_kernel.context import Actor, TenantContext
from oaf_kernel.contracts.m01_identity import Target
from oaf_kernel.errors import ApiError
from pydantic import SecretStr

from oaf_api.m06_agents import service
from oaf_api.m06_agents.types import AGENT_ACTIONS, Agent, AgentAction


def test_the_field_is_optional_and_lists_known_actions() -> None:
    schema = Agent.model_json_schema()
    assert "allowed_actions" not in schema.get("required", [])
    listed = schema["properties"]["allowed_actions"]["anyOf"][0]
    assert listed["items"]["enum"] == list(AGENT_ACTIONS)
    assert set(AGENT_ACTIONS) == set(get_args(AgentAction))


def test_each_answer_uses_its_operations_kinds_and_action() -> None:
    """The table names the same kinds the operations admit and the action each asks M1, so an
    answer cannot drift from its operation's check."""
    table = {name: (kinds, action) for name, kinds, action in service._ALLOWED}
    assert table == {
        "edit": (
            service.KINDS["update_agent_draft"],
            service.OPERATION_ACTIONS["updateAgentDraft"],
        ),
        "test": (
            service.KINDS["freeze_draft_for_test"],
            service.OPERATION_ACTIONS["startAgentTestRun"],
        ),
        "run": (frozenset({"session", "api_key", "delegation"}), "agent.run"),
        "publish": (service.KINDS["publish_agent"], service.OPERATION_ACTIONS["publishAgent"]),
        "stop": (service.KINDS["stop_agent"], service.OPERATION_ACTIONS["stopAgent"]),
        "delete": (service.KINDS["delete_agent"], service.OPERATION_ACTIONS["deleteAgent"]),
    }
    # ``draft`` and ``copy`` are decided by the draft rule and ``may_copy``.
    assert set(AGENT_ACTIONS) - set(table) == {"draft", "copy"}


class _CountingAuthorizer:
    """M1 that grants ``allowed`` on every target and counts the decisions it is asked for."""

    def __init__(self, allowed: set[str]) -> None:
        self.allowed = allowed
        self.asked: list[str] = []

    async def filter_authorized(
        self, ctx: TenantContext, action: str, targets: Sequence[Target]
    ) -> list[Target]:
        self.asked.extend(action for _ in targets)
        return list(targets) if action in self.allowed else []

    async def authorize(
        self, ctx: TenantContext, action: str, target: Target | None = None
    ) -> None:
        self.asked.append(action)
        if action not in self.allowed:
            raise ApiError("auth.forbidden", status=403)


def _answer(allowed: set[str]) -> tuple[list[str], list[str]]:
    agents = service.PostgresAgents.__new__(service.PostgresAgents)
    m1 = _CountingAuthorizer(allowed)
    agents._authorizer = m1  # type: ignore[assignment]
    ctx = TenantContext(
        tenant_id="ten_00000000000000000000000000000001",
        actor=Actor(kind="user", id="usr_00000000000000000000000000000001"),
        credential="session",
        credential_hash=SecretStr("not-a-credential"),
        source="ui",
        request_id="req_allowed_actions",
    )
    listed = asyncio.run(agents.allowed_actions(ctx, "agt_00000000000000000000000000000001"))
    return list(listed), m1.asked


def test_the_draft_rights_are_asked_once() -> None:
    """``copy`` reuses the draft's sight the list has just decided: M1 is asked each action once,
    and nothing about a copy when the caller may not see the draft."""
    every = {action for _, _, action in service._ALLOWED} | {service.COPY, service.READ}
    listed, asked = _answer(every)
    assert listed == list(AGENT_ACTIONS)
    assert sorted(asked) == sorted(
        [a for _, _, a in service._ALLOWED] + [service.COPY, service.READ]
    )
    listed, asked = _answer({"agent.run", service.COPY, service.READ})
    assert listed == ["run"]
    assert sorted(asked) == sorted(a for _, _, a in service._ALLOWED)
