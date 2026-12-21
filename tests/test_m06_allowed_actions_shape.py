# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``Agent.allowed_actions``'s shape and table, without a database (the decisions themselves are
in ``tests/m06/test_allowed_actions.py``)."""

from typing import get_args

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
