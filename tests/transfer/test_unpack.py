# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Reading a transfer file: what it refuses, and what it puts back (oaf-api#98).

No database. The round trip here is **pack then plan**: the file is made from drafts, the blanks
are filled, and the graph the import would write is checked against the kernel's own ``validate``.
That is the half of "both drafts validate there once the blanks are filled" that needs no install;
``tests/m08/test_transfer.py`` is the half that does.
"""

import json
from typing import Any

import pytest
from oaf_kernel.errors import ApiError
from oaf_kernel.expressions import CelExpressionLibrary
from oaf_kernel.workflows.graph import validate
from oaf_kernel.workflows.node_kinds import CATALOGUE_V1, NodeKindCatalogue

from oaf_api.m06_agents.types import MAX_TEXT
from oaf_api.new_drafts import Made
from oaf_api.transfer import unpack
from oaf_api.transfer.refs import MAX_DEPTH, REMOVED
from oaf_api.transfer.types import (
    MAX_BUNDLE_BYTES,
    MAX_ITEMS,
    DefinitionBundle,
    ImportedModelChoice,
)
from tests.transfer.test_pack import packed

NEW_READER = "agt_" + "b" * 32
NEW_NEWSLETTER = "wf_" + "c" * 32
NEW_CHILD = "wf_" + "d" * 32
MY_GMAIL = "conn_" + "e" * 32
MY_GITHUB = "conn_" + "f" * 32
MY_PROVIDER = "prv_" + "0" * 32

MADE = Made(
    agents={"feed reader": NEW_READER},
    workflows={"daily news": NEW_NEWSLETTER, "tell me it broke": NEW_CHILD},
)


def choices(bundle: DefinitionBundle) -> tuple[dict[str, str], dict[str, ImportedModelChoice]]:
    """Every blank filled with something of this workspace, of the kind the blank asked for."""
    mine = {"gmail": MY_GMAIL, "github_token": MY_GITHUB, "connection": MY_GMAIL}
    connections = {b.name: mine.get(b.kind or "connection", MY_GMAIL) for b in bundle.connections}
    models = {
        b.name: ImportedModelChoice(provider_id=MY_PROVIDER, model_name=b.model_name)
        for b in bundle.models
    }
    return connections, models


def planned(bundle: DefinitionBundle) -> tuple[Any, Any]:
    connections, models = choices(bundle)
    unpack.check(bundle)
    unpack.check_choices(bundle, connections, models)
    agents, workflows = unpack.plan(bundle, connections, models)
    return agents, workflows


def edited(bundle: DefinitionBundle, **change: Any) -> DefinitionBundle:
    """``bundle`` with top-level fields replaced, as a hand-edited file would be."""
    document = bundle.model_dump(mode="json")
    document.update(change)
    return DefinitionBundle.model_validate(document)


# ----------------------------------------------------------------- the round trip


def test_the_blanks_are_put_back_and_both_drafts_still_validate() -> None:
    bundle = packed()
    agents, workflows = planned(bundle)
    change = agents[0].change(MADE)
    assert change.connections == [MY_GMAIL]
    assert change.model is not None and change.model.provider_id == MY_PROVIDER
    assert change.model.model_name == "a-model"
    assert change.engine_settings is not None
    assert change.engine_settings.model_dump() == {
        "git": {"connection_id": MY_GITHUB, "base_ref": "main"}
    }
    daily = next(w for w in workflows if w.name == "daily news")
    graph = daily.draft(MADE).graph
    assert graph is not None
    settings = {n.id: n.settings for n in graph.nodes}
    assert settings["read"]["agent_id"] == NEW_READER
    assert settings["send"]["connection_id"] == MY_GMAIL
    assert settings["also"]["workflow_id"] == NEW_CHILD
    assert settings["write"]["quick_agent"]["model"] == {
        "provider_id": MY_PROVIDER,
        "model_name": "a-model",
    }
    assert daily.draft(MADE).settings is not None
    assert daily.draft(MADE).settings.error_workflow_id == NEW_CHILD  # type: ignore[union-attr]
    assert validate(graph, CATALOGUE_V1, library=CelExpressionLibrary()) == []


def test_the_whole_agent_draft_is_written_back() -> None:
    change = planned(packed())[0][0].change(MADE)
    assert change.prompt == "Sort the stories by topic."
    assert change.guidelines == "Be short."
    assert change.max_spend is not None and str(change.max_spend) == "2.50"
    assert change.tools is not None
    assert [(t.tool_id, t.schema_version) for t in change.tools] == [("rss.read", 1)]
    # Every field the file carries is sent, so nothing a specialisation seeded is left behind.
    assert {"prompt", "guidelines", "tools", "model", "connections"} <= change.model_fields_set


def test_a_child_agent_becomes_the_id_the_batch_was_given() -> None:
    from tests.transfer.definitions import agent

    aide = agent(agent_id="agt_" + "2" * 32, name="aide")
    bundle = packed(agents=[agent(child_agents=[aide.id]), aide])
    agents, _ = planned(bundle)
    made = Made(agents={"feed reader": NEW_READER, "aide": "agt_" + "7" * 32}, workflows={})
    assert agents[0].change(made).child_agents == ["agt_" + "7" * 32]


def test_the_plan_names_each_thing_once_in_the_files_order() -> None:
    agents, workflows = planned(packed())
    assert [a.key for a in agents] == ["feed reader"]
    assert [w.key for w in workflows] == ["daily news", "tell me it broke"]
    assert agents[0].specialisation == "tooling"


def test_an_agent_type_this_install_does_not_list_is_dropped_not_refused() -> None:
    document = packed().model_dump(mode="json")
    document["agents"][0]["specialisation"] = "haruspicy"
    bundle = DefinitionBundle.model_validate(document)
    agents, _ = planned(bundle)
    assert agents[0].specialisation is None
    # And the file's own prompt and guidelines still arrive, which is what a type would have
    # seeded: nothing of the draft is lost with the label.
    change = agents[0].change(MADE)
    assert change.prompt == "Sort the stories by topic." and change.guidelines == "Be short."


# ----------------------------------------------------------------- what the import refuses


def test_an_unknown_format_version_is_refused() -> None:
    with pytest.raises(ApiError) as caught:
        unpack.check(edited(packed(), format_version=2))
    assert caught.value.code == "request.validation"
    assert caught.value.details == {
        "field": "format_version",
        "reason": "unsupported",
        "supported": [1],
    }


def test_a_file_over_the_limit_is_refused() -> None:
    """Every text field has a bound of its own, so the limit is reached by filling several of
    them: a file **within** every per-field bound can still be too big to read."""
    long_text = "x" * MAX_TEXT
    one = packed().agents[0].model_dump(mode="json")
    full = {
        **one,
        "prompt": long_text,
        "role": long_text,
        "purpose": long_text,
        "background_knowledge": long_text,
        "guidelines": long_text,
    }
    many = [{**full, "name": f"agent {n}"} for n in range(11)]
    document = packed().model_dump(mode="json")
    document["agents"] = many
    document["workflows"] = []
    with pytest.raises(ApiError) as caught:
        unpack.check(DefinitionBundle.model_validate(document))
    assert caught.value.code == "request.too_large" and caught.value.status == 413
    assert caught.value.details["limit"] == MAX_BUNDLE_BYTES


def test_a_file_naming_an_identifier_of_an_install_is_refused() -> None:
    """A file this release wrote never carries one, so one that does was edited by hand -- and its
    values would be written straight into a draft of this workspace."""
    document = packed().model_dump(mode="json")
    document["agents"][0]["prompt"] = "use conn_" + "5" * 32
    with pytest.raises(ApiError) as caught:
        unpack.check(DefinitionBundle.model_validate(document))
    assert caught.value.details["reason"] == "holds_an_identifier"
    assert caught.value.details["at"] == ["agents[0].prompt"]


def test_a_step_naming_something_the_file_does_not_hold_arrives_as_a_name() -> None:
    """Measured, because it is the one reference the import does **not** catch.

    A step's settings are an open map, so an unresolved name there is written into the draft as a
    name. It is not an id of another install -- a file carrying one of those is refused whole --
    and ``graph.validate`` says nothing about it, because whether an ``agent_id`` names anything
    is publish's question and not the graph's. Only a hand-edited file gets here.
    """
    document = packed().model_dump(mode="json")
    for item in document["workflows"]:
        for one in item["graph"]["nodes"]:
            if one["id"] == "read":
                one["settings"]["agent_id"] = "somebody else"
    bundle = DefinitionBundle.model_validate(document)
    _, workflows = planned(bundle)
    graph = next(w for w in workflows if w.name == "daily news").draft(MADE).graph
    assert graph is not None
    settings = {n.id: n.settings for n in graph.nodes}
    assert settings["read"]["agent_id"] == "somebody else"
    assert validate(graph, CATALOGUE_V1, library=CelExpressionLibrary()) == []


def test_a_file_hiding_an_identifier_under_a_nested_id_field_is_refused_too() -> None:
    """The import's half of the same hole: the value would be written straight into a draft."""
    document = packed().model_dump(mode="json")
    document["agents"][0]["output_schema"] = {"properties": {"id": {"const": "conn_" + "5" * 32}}}
    with pytest.raises(ApiError) as caught:
        unpack.check(DefinitionBundle.model_validate(document))
    assert caught.value.details["reason"] == "holds_an_identifier"
    assert caught.value.details["at"] == ["agents[0].output_schema.properties.id.const"]


def test_a_hand_edited_name_or_node_id_holding_an_identifier_is_refused() -> None:
    """The paths a file this release wrote can never carry one, so a file that does was edited.

    These two were exempt from the check until a reviewer pointed out that a name is derived from
    a person's own text: an agent named ``agt_...`` passed, and the import wrote that as the new
    draft's name.
    """
    for where, edit in (
        ("a name", lambda d: d["agents"][0].update(name="agt_" + "1" * 32)),
        ("a node id", lambda d: d["workflows"][0]["graph"]["nodes"][0].update(id="nd_" + "1" * 32)),
    ):
        document = packed().model_dump(mode="json")
        edit(document)
        with pytest.raises(ApiError, match="request.validation") as caught:
            unpack.check(DefinitionBundle.model_validate(document))
        assert caught.value.details["reason"] == "holds_an_identifier", where


def test_the_refusal_says_where_and_never_what() -> None:
    """``details.at`` is a path, and a path runs through map keys -- so the refusal that says an
    identifier was found must not quote the identifier back."""
    document = packed().model_dump(mode="json")
    document["agents"][0]["output_schema"] = {"properties": {"conn_" + "5" * 32: {}}}
    with pytest.raises(ApiError) as caught:
        unpack.check(DefinitionBundle.model_validate(document))
    at = caught.value.details["at"]
    assert at == [f"agents[0].output_schema.properties.{REMOVED}: name"]
    assert "conn_" + "5" * 32 not in json.dumps(caught.value.details)


@pytest.mark.parametrize("levels", [MAX_DEPTH + 10, 300, 900])
def test_a_file_nested_deeper_than_the_limit_is_refused_not_a_crash(levels: int) -> None:
    """Just past the limit, and past where the serializer itself gives up: both are a refusal with
    a reason, not an error of this process and a 500."""
    deep: Any = {"end": True}
    for _ in range(levels):
        deep = {"in": deep}
    document = packed().model_dump(mode="json")
    document["agents"][0]["output_schema"] = deep
    with pytest.raises(ApiError) as caught:
        unpack.check(DefinitionBundle.model_validate(document))
    assert caught.value.details == {"field": "bundle", "reason": "too_deep", "limit": MAX_DEPTH}


def test_an_empty_file_and_one_with_too_many_things_are_refused() -> None:
    with pytest.raises(ApiError) as empty:
        unpack.check(edited(packed(), agents=[], workflows=[]))
    assert empty.value.details["reason"] == "empty"
    # Each list has a bound of its own; the two together are what this refusal is about.
    one = packed().agents[0].model_dump(mode="json")
    other = packed().workflows[0].model_dump(mode="json")
    agents = [{**one, "name": f"agent {n}"} for n in range(MAX_ITEMS // 2 + 1)]
    workflows = [{**other, "name": f"workflow {n}"} for n in range(MAX_ITEMS // 2)]
    assert len(agents) + len(workflows) == MAX_ITEMS + 1
    with pytest.raises(ApiError) as over:
        unpack.check(edited(packed(), agents=agents, workflows=workflows))
    assert over.value.details == {
        "field": "bundle",
        "reason": "too_many_items",
        "limit": MAX_ITEMS,
    }


def test_two_things_with_one_name_in_the_file_are_refused() -> None:
    one = packed().agents[0].model_dump(mode="json")
    with pytest.raises(ApiError) as caught:
        unpack.check(edited(packed(), agents=[one, dict(one)], workflows=[]))
    assert caught.value.details == {
        "field": "agents",
        "reason": "duplicate_name",
        "name": "feed reader",
    }


def test_a_reference_the_file_does_not_hold_is_refused() -> None:
    document = packed().model_dump(mode="json")
    document["agents"][0]["child_agents"] = ["nobody"]
    with pytest.raises(ApiError) as caught:
        unpack.check(DefinitionBundle.model_validate(document))
    assert caught.value.details == {
        "field": "agents.feed reader.child_agents",
        "reason": "unknown_reference",
        "name": "nobody",
    }


def test_every_blank_must_be_answered_and_nothing_else_may_be() -> None:
    bundle = packed()
    connections, models = choices(bundle)
    with pytest.raises(ApiError) as missing:
        unpack.check_choices(bundle, {}, models)
    assert missing.value.details["reason"] == "missing"
    assert missing.value.details["names"] == ["github_token", "gmail"]
    with pytest.raises(ApiError) as extra:
        unpack.check_choices(bundle, {**connections, "nothing": MY_GMAIL}, models)
    assert extra.value.details == {
        "field": "connections",
        "reason": "unknown",
        "names": ["nothing"],
    }
    with pytest.raises(ApiError) as no_model:
        unpack.check_choices(bundle, connections, {})
    assert no_model.value.details["field"] == "models"
    unpack.check_choices(bundle, connections, models)  # and the full answer passes


# ----------------------------------------------------------------- what this install is missing


def test_a_tool_and_a_step_kind_this_install_does_not_have_are_reported() -> None:
    bundle = packed()
    wanted = unpack.tools_wanted(bundle)
    assert set(wanted) == {
        ("rss.read", 1),
        ("gmail.send", 1),
        ("memory.read", 1),
        ("memory.save", 1),
    }
    assert wanted["rss.read", 1] == ["agent:feed reader"]
    assert wanted["gmail.send", 1] == ["workflow:daily news.nodes.send"]
    empty = NodeKindCatalogue([])
    found = unpack.missing(bundle, tools={("rss.read", 1): True}, catalogue=empty)
    tools = [one for one in found if one.kind == "tool"]
    assert sorted(one.ref for one in tools) == ["gmail.send@1", "memory.read@1", "memory.save@1"]
    assert tools[0].needed_by == ["workflow:daily news.nodes.send"]
    kinds = {one.ref for one in found if one.kind == "node_kind"}
    assert "agent.published@1" in kinds and "tool.call@1" in kinds


def test_nothing_is_missing_when_this_install_has_it_all() -> None:
    bundle = packed()
    here = dict.fromkeys(unpack.tools_wanted(bundle), True)
    assert unpack.missing(bundle, tools=here, catalogue=CATALOGUE_V1) == []


def test_the_note_about_typed_values_follows_the_file() -> None:
    notes = unpack.notes(packed())
    assert [one.item for one in notes] == ["workflow:daily news"]
    assert "settings.vars" in notes[0].where


def test_the_limit_is_on_the_file_and_not_on_the_bytes_a_client_sent() -> None:
    """Said plainly, because the two are not the same thing.

    The limit is the file's canonical JSON, so one file sent pretty-printed and sent minified is
    one size and is accepted or refused the same way. It is **not** a cap on the request body:
    a client can pad a small file with whitespace and this process will read all of it, as it will
    for every other route -- no route of this service caps the body it is sent.
    """
    bundle = packed()
    spaced = json.dumps(bundle.model_dump(mode="json"), indent=4)
    tight = json.dumps(bundle.model_dump(mode="json"), separators=(",", ":"))
    assert len(spaced) > len(tight) * 2
    unpack.check(DefinitionBundle.model_validate(json.loads(spaced)))
    unpack.check(DefinitionBundle.model_validate(json.loads(tight)))
