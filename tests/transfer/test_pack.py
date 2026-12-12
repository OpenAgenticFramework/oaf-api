# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""What the transfer file holds, and what it must never hold (oaf-api#98).

No database: ``pack`` is a pure function over definitions, which is what lets the central claim --
the file carries no id of the install it came from -- be a property of the code rather than of one
run of one install.
"""

import json
from typing import Any

from oaf_kernel.contracts.m08_workflows import WorkflowSettings
from oaf_kernel.workflows.node_kinds import CATALOGUE_V1

from oaf_api.transfer import pack
from oaf_api.transfer.refs import NAMES, id_shaped
from oaf_api.transfer.types import FORMAT_VERSION, DefinitionBundle
from tests.transfer.definitions import (
    AVATAR,
    GIT_CONNECTION,
    NOW,
    PLANTED,
    SEND_CONNECTION,
    USER,
    agent,
    child_workflow,
    workflow,
)

KINDS = {SEND_CONNECTION: "gmail", GIT_CONNECTION: "github_token"}


def packed(*, connection_kinds: dict[str, str] | None = None, **more: Any) -> DefinitionBundle:
    agents = more.pop("agents", [agent()])
    workflows = more.pop("workflows", [workflow(), child_workflow()])
    return pack.pack(
        agents,
        workflows,
        connection_kinds=KINDS if connection_kinds is None else connection_kinds,
        provider_kinds=more.pop("provider_kinds", {}) or _every_provider(agents, workflows),
        exported_at=NOW,
    )


def _every_provider(agents: Any, workflows: Any) -> dict[str, str]:
    _, models = pack.used(agents, workflows)
    return {provider: "openai" for provider, _ in models}


def text_of(bundle: DefinitionBundle) -> str:
    return json.dumps(bundle.model_dump(mode="json"))


def node(bundle: DefinitionBundle, name: str, node_id: str) -> dict[str, Any]:
    workflow_item = next(w for w in bundle.workflows if w.name == name)
    return dict(next(n for n in workflow_item.graph.nodes if n.id == node_id).settings)


# ----------------------------------------------------------------- what never travels


def test_no_identifier_of_the_source_is_anywhere_in_the_file() -> None:
    """The ticket's own control: no connection, provider, file, user or workspace id -- and no
    agent or workflow id either -- appears in the file, by **any** route."""
    written = text_of(packed())
    assert [one for one in PLANTED if one in written] == []
    assert id_shaped.search(written) is None


def test_a_connection_becomes_a_blank_with_its_kind_and_where_it_is_used() -> None:
    bundle = packed()
    assert [(b.name, b.kind) for b in bundle.connections] == [
        ("gmail", "gmail"),
        ("github_token", "github_token"),
    ]
    gmail = bundle.connections[0]
    assert "agent:feed reader.connections" in gmail.used_by
    assert "workflow:daily news.nodes.send" in gmail.used_by
    assert node(bundle, "daily news", "send")["connection_id"] == "gmail"
    assert bundle.agents[0].connections == ["gmail"]


def test_a_connection_whose_kind_could_not_be_read_is_still_a_blank() -> None:
    """The export never fails because the person may not use a connection an agent binds; the
    blank is there with no kind, and still has to be filled."""
    bundle = packed(connection_kinds={})
    assert [(b.name, b.kind) for b in bundle.connections] == [
        ("connection", None),
        ("connection (2)", None),
    ]


def test_a_model_becomes_its_name_and_its_providers_kind() -> None:
    bundle = packed()
    assert [(b.name, b.model_name, b.provider_kind) for b in bundle.models] == [
        ("openai/a-model", "a-model", "openai"),
        ("openai/a-smaller-model", "a-smaller-model", "openai"),
    ]
    assert bundle.agents[0].model == "openai/a-model"
    assert bundle.agents[0].fallback == ["openai/a-smaller-model"]
    # The quick agent inside the graph names the same blank, in the place the provider id was.
    quick = node(bundle, "daily news", "write")["quick_agent"]
    assert quick["model"] == {"provider_id": "openai/a-model", "model_name": "a-model"}


def test_a_provider_that_is_gone_leaves_a_blank_with_no_kind() -> None:
    bundle = packed(provider_kinds={"nothing": "openai"})
    assert [(b.name, b.provider_kind) for b in bundle.models] == [
        ("model/a-model", None),
        ("model/a-smaller-model", None),
    ]


def test_the_people_an_approval_asks_do_not_travel() -> None:
    bundle = packed()
    assert USER not in text_of(bundle)
    assert "recipients" not in node(bundle, "daily news", "approve")
    assert (
        "approval_recipients"
        in next(w for w in bundle.workflows if w.name == "daily news").left_out
    )


def test_an_identifier_a_person_typed_into_free_text_is_removed_and_recorded() -> None:
    stray = f"ask {SEND_CONNECTION} about it"
    bundle = packed(agents=[agent(prompt=stray)])
    assert bundle.agents[0].prompt == ""
    assert bundle.removed_ids == ["agents[0].prompt"]
    assert SEND_CONNECTION not in text_of(bundle)


# ----------------------------------------------------------------- what travels, and how


def test_definitions_refer_to_each_other_by_local_name() -> None:
    bundle = packed(agents=[agent(child_agents=[]), agent(agent_id="agt_" + "2" * 32, name="aide")])
    assert [a.name for a in bundle.agents] == ["feed reader", "aide"]
    assert node(bundle, "daily news", "read")["agent_id"] == "feed reader"
    assert node(bundle, "daily news", "also")["workflow_id"] == "tell me it broke"
    daily = next(w for w in bundle.workflows if w.name == "daily news")
    assert daily.settings.error_workflow_id == "tell me it broke"


def test_a_child_agent_is_named_and_one_that_could_not_be_read_is_said_so() -> None:
    child = agent(agent_id="agt_" + "2" * 32, name="aide")
    both = packed(agents=[agent(child_agents=[child.id]), child])
    assert both.agents[0].child_agents == ["aide"]
    assert "references_that_could_not_be_read" not in both.agents[0].left_out
    alone = packed(agents=[agent(child_agents=[child.id])])
    assert alone.agents[0].child_agents == []
    assert "references_that_could_not_be_read" in alone.agents[0].left_out


def test_two_things_with_one_name_get_one_name_each() -> None:
    bundle = packed(
        agents=[agent(), agent(agent_id="agt_" + "2" * 32), agent(agent_id="agt_" + "e" * 32)]
    )
    assert [a.name for a in bundle.agents] == [
        "feed reader",
        "feed reader (2)",
        "feed reader (3)",
    ]


def test_the_whole_draft_travels() -> None:
    one = packed().agents[0]
    source = agent()
    assert (one.prompt, one.guidelines, one.role, one.purpose) == (
        source.prompt,
        source.guidelines,
        source.role,
        source.purpose,
    )
    assert one.max_spend == "2.50"
    assert one.specialisation == "tooling"
    assert [(t.tool_id, t.schema_version) for t in one.tools] == [("rss.read", 1)]
    assert one.engine is not None and one.engine.engine_id == "minimal"
    assert one.engine_settings.model_dump() == {
        "git": {"connection_id": "github_token", "base_ref": "main"}
    }
    assert one.allowed_hosts == ["example.com"] and one.runner_labels == ["linux"]


def test_the_format_version_and_the_time_are_the_files_own() -> None:
    bundle = packed()
    assert bundle.format_version == FORMAT_VERSION
    assert bundle.exported_at == NOW


# ----------------------------------------------------------------- what is said about each item


def test_each_item_lists_what_was_left_out() -> None:
    bundle = packed()
    assert set(pack.AGENT_LEFT_OUT) <= set(bundle.agents[0].left_out)
    assert "avatar" in bundle.agents[0].left_out
    assert set(pack.WORKFLOW_LEFT_OUT) <= set(bundle.workflows[0].left_out)
    assert AVATAR not in text_of(bundle)


def test_an_agent_with_no_picture_does_not_say_one_was_left_out() -> None:
    bundle = packed(agents=[agent(avatar_file_id=None)])
    assert "avatar" not in bundle.agents[0].left_out


def test_each_item_says_where_a_password_may_have_been_typed() -> None:
    bundle = packed()
    daily = next(w for w in bundle.workflows if w.name == "daily news")
    assert "settings.vars" in daily.may_hold_secrets
    assert "nodes.send.args" in daily.may_hold_secrets
    assert "nodes.feeds.source" in daily.may_hold_secrets
    # And the variables themselves are copied as they are: the warning is the point, not a change.
    assert daily.settings.vars == {"tone": "plain", "api_key": "s3cret"}
    assert bundle.agents[0].may_hold_secrets == []


def test_a_workflow_with_no_variables_and_no_typed_settings_says_nothing() -> None:
    bare = child_workflow()
    bundle = packed(workflows=[bare], agents=[])
    assert bundle.workflows[0].may_hold_secrets == []
    assert bundle.workflows[0].settings == WorkflowSettings()


# ----------------------------------------------------------------- the id table itself


def test_every_id_field_the_installed_catalogue_declares_is_in_the_table() -> None:
    """The tripwire for the one thing the walks cannot discover for themselves.

    ``refs.NAMES`` is how an id in a step's settings is found. A step kind that declares a field
    named for an id and is not in that table would have its id carried into the file, where
    ``scrub`` would remove it -- so nothing leaks, but the step arrives broken and the person is
    told only that something was removed. This fails the day a kind adds such a field.
    """
    for kind in CATALOGUE_V1:
        declared = set(kind.settings_schema.get("properties", {}))
        for field in declared:
            if field.endswith("_id") or field == "recipients":
                assert field in NAMES, f"{kind.slug}@{kind.version} declares {field}"


def test_a_name_already_taken_gets_the_next_number() -> None:
    assert pack.unique_name("a", []) == "a"
    assert pack.unique_name("a", ["a"]) == "a (2)"
    assert pack.unique_name("a", ["a", "a (2)"]) == "a (3)"
