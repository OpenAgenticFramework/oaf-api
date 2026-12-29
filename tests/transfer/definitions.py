# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Drafts to pack, built here rather than read from a database (oaf-api#98).

The workflow is the **newsletter starter's own graph**, with real ids planted in it, so the file
and the import are measured against a graph a release ships and the kernel's own ``validate``
passes -- not against one written to suit the test. Every id is a module constant, so a test can
assert the file carries none of them.
"""

from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

from oaf_kernel.contracts.m06_agents import AgentEngineSettings
from oaf_kernel.contracts.m08_workflows import (
    Edge,
    Node,
    NodeKindRef,
    Position,
    WorkflowGraph,
    WorkflowSettings,
)

from oaf_api.m06_agents.types import (
    Agent,
    AgentModelChoice,
    AgentTool,
    DraftExample,
    EngineChoice,
)
from oaf_api.m08_workflows.types import Workflow
from oaf_api.starters.newsletter import NEWSLETTER
from oaf_api.starters.values import check_values
from tests.starters.test_newsletter import VALUES

NOW = datetime(2026, 12, 12, 9, 0, tzinfo=UTC)

READER = "agt_" + "1" * 32
HELPER = "agt_" + "2" * 32
NEWSLETTER_ID = "wf_" + "3" * 32
CHILD_WORKFLOW = "wf_" + "4" * 32
SEND_CONNECTION = "conn_" + "5" * 32
GIT_CONNECTION = "conn_" + "6" * 32
PROVIDER = "prv_" + "7" * 32
AVATAR = "fil_" + "8" * 32
USER = "usr_" + "9" * 32
WORKSPACE = "ten_" + "a" * 32

#: Every id planted in the drafts below, so one assertion can cover them all.
PLANTED: tuple[str, ...] = (
    READER,
    HELPER,
    NEWSLETTER_ID,
    CHILD_WORKFLOW,
    SEND_CONNECTION,
    GIT_CONNECTION,
    PROVIDER,
    AVATAR,
    USER,
    WORKSPACE,
)

MODEL = AgentModelChoice(provider_id=PROVIDER, model_name="a-model")
FALLBACK = AgentModelChoice(provider_id=PROVIDER, model_name="a-smaller-model")


def agent(
    agent_id: str = READER,
    name: str = "feed reader",
    **more: Any,
) -> Agent:
    """One agent draft, with every field the file carries filled in."""
    fields: dict[str, Any] = {
        "id": agent_id,
        "name": name,
        "specialisation": "tooling",
        "role": "reader",
        "purpose": "read the feeds",
        "avatar_file_id": AVATAR,
        "background_knowledge": "the house style",
        "prompt": "Sort the stories by topic.",
        "guidelines": "Be short.",
        "examples": [DraftExample(input="in", output="out")],
        "model": MODEL,
        "fallback": [FALLBACK],
        "reasoning_strategy": "none",
        "creativity": 0.2,
        "max_tokens": 1024,
        "engine": EngineChoice(engine_id="minimal", version="0.4.0"),
        "engine_settings": AgentEngineSettings.model_validate(
            {"git": {"connection_id": GIT_CONNECTION, "base_ref": "main"}}
        ),
        "tools": [
            AgentTool(
                tool_id="rss.read",
                schema_version=1,
                approval_off=False,
                safe_after_untrusted=False,
            )
        ],
        "connections": [SEND_CONNECTION],
        "runner_labels": ["linux"],
        "allowed_hosts": ["example.com"],
        "output_schema": {"type": "object"},
        "input_schema": None,
        "summary_only": False,
        "max_steps": 50,
        "max_spend": Decimal("2.50"),
        "long_lived": False,
        "idle_pause": None,
        "child_agents": [],
        "max_run_time": 900,
        "state": "draft",
        "revision": 3,
        # The robot is metadata: an export leaves it out, as it leaves out the picture.
        "avatar_seed": "rbt_" + "1" * 16,
        "created_by": USER,
        "created_at": NOW,
        "updated_at": NOW,
    }
    fields.update(more)
    return Agent.model_validate(fields)


def newsletter_graph(*, auto_send: bool = False) -> WorkflowGraph:
    """The starter's graph with ``READER`` as its agent, plus a sub-workflow node, so the fixture
    carries every kind of reference one file has to carry."""
    checked = check_values(NEWSLETTER.starter, {**VALUES, "connection_id": SEND_CONNECTION})
    built = NEWSLETTER.build(checked, {"connection_id": "gmail"}, MODEL, "en", USER)
    assert built.graph is not None
    graph = built.graph({"reader": READER})
    nodes = [
        *graph.nodes,
        Node(
            id="also",
            kind=NodeKindRef(slug="logic.subworkflow", version=1),
            settings={"workflow_id": CHILD_WORKFLOW, "awaited": True},
            position=Position(x=1540, y=0),
            mode="all_items",
        ),
    ]
    edges = [
        *graph.edges,
        Edge(from_node="send", from_port="main", to_node="also", to_port="main"),
    ]
    return WorkflowGraph(nodes=nodes, edges=edges)


def workflow(
    workflow_id: str = NEWSLETTER_ID,
    name: str = "daily news",
    graph: WorkflowGraph | None = None,
    settings: WorkflowSettings | None = None,
) -> Workflow:
    return Workflow(
        id=workflow_id,
        name=name,
        description="the daily issue",
        state="draft",
        revision=4,
        graph=newsletter_graph() if graph is None else graph,
        settings=WorkflowSettings(
            vars={"tone": "plain", "api_key": "s3cret"},
            error_workflow_id=CHILD_WORKFLOW,
            allowed_hosts=["example.com"],
            max_run_time_s=3600,
        )
        if settings is None
        else settings,
        problems=[],
        created_by=USER,
        team_id=None,
        created_at=NOW,
        updated_at=NOW,
    )


def child_workflow() -> Workflow:
    """The sub-workflow and error workflow the newsletter points at: a graph of its own."""
    return workflow(
        workflow_id=CHILD_WORKFLOW,
        name="tell me it broke",
        graph=WorkflowGraph(
            nodes=[
                Node(
                    id="start",
                    kind=NodeKindRef(slug="trigger.workflow", version=1),
                    settings={},
                    position=Position(x=0, y=0),
                    mode="all_items",
                )
            ],
            edges=[],
        ),
        settings=WorkflowSettings(),
    )
