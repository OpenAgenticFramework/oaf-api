# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Slice 2's publish: built-in tools and the ``git`` setting's one connection (S10-5, S10-6;
oaf-api#308).

The names the ticket lists, plus the refusals contract M06 *Publish in slice 2* adds. Its write/act
refusal (S10-5) is undone in phase 3 (oaf-api#547): approval is enforced at run time. Every refusal
is paired with the same draft published once the one thing it is about is put right, so a publish
that refused everything could not pass.
"""

from typing import Any

import pytest
from oaf_kernel.contracts.m05_tools import ToolDescriptor, ToolRef
from oaf_kernel.contracts.m06_agents import AgentEngineSettings, AgentVersionRef
from oaf_kernel.errors import ApiError

from oaf_api.m05_tools.catalogue import BUILTIN_TOOLS, StaticToolCatalogue
from oaf_api.m06_agents.service import PostgresAgents
from oaf_api.m06_agents.types import (
    AgentDraftChange,
    AgentModelChoice,
    AgentToolChoice,
    EngineChoice,
)
from tests.m06.harness import (
    MINIMAL,
    MINIMAL_GIT,
    PLATFORM_NAMES,
    STUB_MODEL,
    STUB_PROVIDER,
    STUB_TOOLS_MODEL,
    RealAgentsHarness,
)

#: The four built-in tools, in the order S18's end-to-end test sends them.
TOOLS = ("files.list", "files.read", "files.write", "git.open_pull_request")
WRITE_ACT = "git.open_pull_request"


def _tools(*, approval_off: bool = True, names: tuple[str, ...] = TOOLS) -> list[AgentToolChoice]:
    """The request S18 sends: ``{tool_id, approval_off}``, no schema version."""
    return [AgentToolChoice(tool_id=t, approval_off=approval_off and t == WRITE_ACT) for t in names]


def _git(connection_id: str, base_ref: str = "main") -> AgentEngineSettings:
    return AgentEngineSettings(git={"connection_id": connection_id, "base_ref": base_ref})


async def _draft(
    h: RealAgentsHarness,
    *,
    tools: list[AgentToolChoice] | None,
    settings: AgentEngineSettings | None,
    model: str = STUB_TOOLS_MODEL,
) -> tuple[Any, str, int]:
    """A draft on ``minimal@0.2.0`` with ``tools`` and ``settings``: (owner ctx, id, revision)."""
    h.engines.descriptors_ = (MINIMAL, MINIMAL_GIT)
    ctx = await h.context("t1", "session", "owner")
    agent = await h.service.create_agent(ctx, "Repo agent", None)
    change: dict[str, Any] = {
        "prompt": "Fix the typo and open a pull request.",
        "model": AgentModelChoice(provider_id=STUB_PROVIDER, model_name=model),
        "engine": EngineChoice(engine_id=MINIMAL_GIT.engine_id, version=MINIMAL_GIT.version),
    }
    if settings is not None:
        change["engine_settings"] = settings
    if tools is not None:
        change["tools"] = tools
    agent = await h.service.update_agent_draft(
        ctx, agent.id, agent.revision, AgentDraftChange(**change)
    )
    return ctx, agent.id, agent.revision


async def _refusal(h: RealAgentsHarness, ctx: Any, agent_id: str, revision: int) -> ApiError:
    with pytest.raises(ApiError) as caught:
        await h.service.publish_agent(ctx, agent_id, revision)
    assert h.version_count(h.row_id(agent_id)) == 0, "a refused publish freezes nothing"
    return caught.value


async def _redraft(
    h: RealAgentsHarness, ctx: Any, agent_id: str, revision: int, **change: Any
) -> int:
    agent = await h.service.update_agent_draft(ctx, agent_id, revision, AgentDraftChange(**change))
    return agent.revision


# ---------------------------------------------------------------- what publish freezes


async def test_publish_binds_git_connection_and_pins_tools(harness: RealAgentsHarness) -> None:
    """S18's agent: the four built-in tools, ``approval_off`` on the write/act one, engine
    ``minimal@0.2.0`` and ``git: {connection_id, base_ref}``. Publish asks M5 whether the
    publisher may use the connection, pins every tool from the catalogue, and freezes the pins
    with their flags, the setting unchanged, and the connection as the one bound connection.
    """
    connection = harness.connections.add()
    ctx, agent_id, revision = await _draft(harness, tools=_tools(), settings=_git(connection))

    # The draft names exact versions, though the request named none: the newest, at the write.
    drafted = await harness.service.get_agent(ctx, agent_id)
    assert [(t.tool_id, t.schema_version, t.approval_off) for t in drafted.tools] == [
        ("files.list", 1, False),
        ("files.read", 1, False),
        ("files.write", 1, False),
        ("git.open_pull_request", 1, True),
    ]

    published = await harness.service.publish_agent(ctx, agent_id, revision)
    frozen = published.definition
    assert harness.connections.checked == [[connection]], "check_usable was asked, once"
    assert frozen.bound_connection_ids == frozenset({connection})
    assert frozen.engine_id == "minimal" and frozen.engine_version == "0.2.0"
    assert (frozen.engine_settings.__pydantic_extra__ or {})["git"] == {
        "connection_id": connection,
        "base_ref": "main",
    }
    expected = await harness.tools.pin_tools(
        ctx, [ToolRef(tool_id=t, schema_version=1) for t in TOOLS]
    )
    by_id = {p.tool_id: p for p in expected}
    assert [(t.pin, t.approval_off, t.safe_after_untrusted) for t in frozen.tools] == [
        (by_id[name], name == WRITE_ACT, False) for name in TOOLS
    ]
    assert all(t.pin.package is None and t.pin.identity_digest is None for t in frozen.tools)
    # ``get_frozen`` carries the same tools and bound connections a run will be given.
    again = await harness.service.get_frozen(ctx, AgentVersionRef(agent_id=agent_id, version=1))
    assert again == frozen


async def test_get_frozen_never_changes_for_a_version(harness: RealAgentsHarness) -> None:
    """With tools: the stored version is what a reader gets every time, and editing the value a
    reader holds -- the ``git`` setting is a mapping the type cannot freeze -- does not reach it.
    """
    connection = harness.connections.add()
    ctx, agent_id, revision = await _draft(harness, tools=_tools(), settings=_git(connection))
    await harness.service.publish_agent(ctx, agent_id, revision)
    ref = AgentVersionRef(agent_id=agent_id, version=1)

    first = await harness.service.get_frozen(ctx, ref)
    git = (first.engine_settings.__pydantic_extra__ or {})["git"]
    git["base_ref"] = "planted"
    git["connection_id"] = "conn_planted"

    again = await harness.service.get_frozen(ctx, ref)
    assert (again.engine_settings.__pydantic_extra__ or {})["git"] == {
        "connection_id": connection,
        "base_ref": "main",
    }
    assert [t.pin.tool_id for t in again.tools] == list(TOOLS)
    assert again.bound_connection_ids == frozenset({connection})
    stored = harness.stored_definition(harness.row_id(agent_id), 1)
    assert "planted" not in str(stored)
    assert [t["pin"]["tool_id"] for t in stored["tools"]] == list(TOOLS)  # type: ignore[index]


async def test_a_later_version_with_other_tools_leaves_the_first_as_it_was(
    harness: RealAgentsHarness,
) -> None:
    """Version 1 keeps its pins, flags, setting and bound connection after the draft changes all
    of them and version 2 is published.

    Reopening a published draft is ``stopAgent``'s, which the slice defers, so the state is put
    back to ``draft`` behind the wall -- the one step this test does not take through the service.
    Everything after it is the service: a draft write with other tools and another connection,
    and a second publish.
    """
    first_conn = harness.connections.add()
    ctx, agent_id, revision = await _draft(harness, tools=_tools(), settings=_git(first_conn))
    await harness.service.publish_agent(ctx, agent_id, revision)
    v1 = AgentVersionRef(agent_id=agent_id, version=1)
    before = await harness.service.get_frozen(ctx, v1)

    harness.su.execute(
        "UPDATE m06_agents.agents SET state = 'draft', current_version = NULL WHERE id = %s",
        (harness.row_id(agent_id),),
    )
    second_conn = harness.connections.add()
    reopened = await harness.service.get_agent(ctx, agent_id)
    changed = await harness.service.update_agent_draft(
        ctx,
        agent_id,
        reopened.revision,
        AgentDraftChange(
            tools=[
                AgentToolChoice(tool_id="files.read", safe_after_untrusted=True),
                AgentToolChoice(tool_id="git.open_pull_request", approval_off=True),
            ],
            engine_settings=_git(second_conn, "release/2"),
        ),
    )
    v2 = await harness.service.publish_agent(ctx, agent_id, changed.revision)
    assert v2.version == 2
    assert [
        (t.pin.tool_id, t.approval_off, t.safe_after_untrusted) for t in v2.definition.tools
    ] == [
        ("files.read", False, True),
        ("git.open_pull_request", True, False),
    ]
    assert v2.definition.bound_connection_ids == frozenset({second_conn})

    after = await harness.service.get_frozen(ctx, v1)
    assert after == before
    assert [(t.pin.tool_id, t.approval_off, t.safe_after_untrusted) for t in after.tools] == [
        (name, name == WRITE_ACT, False) for name in TOOLS
    ]
    assert after.bound_connection_ids == frozenset({first_conn})
    assert (after.engine_settings.__pydantic_extra__ or {})["git"] == {
        "connection_id": first_conn,
        "base_ref": "main",
    }


# ---------------------------------------------------------------- what publish refuses


async def test_publish_accepts_write_act_tool_with_approval_on(
    harness: RealAgentsHarness,
) -> None:
    """Phase 3 (oaf-api#547, undoing slice 2's S10-5 refusal): a write/act tool at its default --
    approval on -- publishes, and the version freezes ``approval_off=False``, which is what M9's
    ``begin_operation`` reads to open a ``tool_approval`` at run time. Nothing about it is refused
    and nothing is turned off on the builder's behalf."""
    connection = harness.connections.add()
    ctx, agent_id, revision = await _draft(
        harness, tools=_tools(approval_off=False), settings=_git(connection)
    )
    published = await harness.service.publish_agent(ctx, agent_id, revision)
    assert published.version == 1
    frozen = {t.pin.tool_id: t for t in published.definition.tools}
    assert (frozen[WRITE_ACT].approval_off, frozen[WRITE_ACT].safe_after_untrusted) == (
        False,
        False,
    )
    again = await harness.service.get_frozen(ctx, AgentVersionRef(agent_id=agent_id, version=1))
    assert {t.pin.tool_id: t.approval_off for t in again.tools}[WRITE_ACT] is False


async def test_publish_accepts_write_act_tool_with_approval_off(
    harness: RealAgentsHarness,
) -> None:
    """The other way: a builder who turns approval off for the write/act tool still publishes, and
    the version freezes ``approval_off=True``, so the run's calls go unattended."""
    connection = harness.connections.add()
    ctx, agent_id, revision = await _draft(
        harness, tools=_tools(approval_off=True), settings=_git(connection)
    )
    published = await harness.service.publish_agent(ctx, agent_id, revision)
    assert published.version == 1
    frozen = {t.pin.tool_id: t.approval_off for t in published.definition.tools}
    assert frozen[WRITE_ACT] is True


async def test_publish_refuses_tools_on_model_without_tool_capability(
    harness: RealAgentsHarness,
) -> None:
    """A model whose ``ModelCapabilities.tools`` is false cannot be given tools; the same draft
    publishes on the provider's tool-capable model, and the tool-less model publishes with no
    tools -- so the refusal is the pair, not either half."""
    connection = harness.connections.add()
    ctx, agent_id, revision = await _draft(
        harness, tools=_tools(), settings=_git(connection), model=STUB_MODEL
    )
    refused = await _refusal(harness, ctx, agent_id, revision)
    assert (refused.code, refused.status) == ("agent.model_lacks_capability", 400)
    assert refused.details == {"capability": "tools", "model": STUB_MODEL}

    no_tools = await _redraft(harness, ctx, agent_id, revision, tools=None)
    assert (await harness.service.publish_agent(ctx, agent_id, no_tools)).definition.tools == ()

    ctx2, other, rev2 = await _draft(harness, tools=_tools(), settings=_git(connection))
    assert (await harness.service.publish_agent(ctx2, other, rev2)).version == 1


@pytest.mark.parametrize("tool", TOOLS)
async def test_publish_refuses_checkout_tools_without_git_setting(
    harness: RealAgentsHarness, tool: str
) -> None:
    """Every ``files.*`` and ``git.*`` tool works only on a checkout, so an agent with no ``git``
    setting cannot have one (S10-6). The control adds the setting and nothing else."""
    ctx, agent_id, revision = await _draft(harness, tools=_tools(names=(tool,)), settings=None)
    refused = await _refusal(harness, ctx, agent_id, revision)
    assert (refused.code, refused.details) == ("agent.setting_unsupported", {"setting": "tools[0]"})

    connection = harness.connections.add()
    revision = await _redraft(harness, ctx, agent_id, revision, engine_settings=_git(connection))
    assert (await harness.service.publish_agent(ctx, agent_id, revision)).version == 1


def _platform_package_tool(tool_id: str) -> ToolDescriptor:
    """A tool of the signed ``oaf/builtin`` package, as M5's catalogue describes one: its id may
    start with ``files.`` and it is not a built-in (``source`` is ``extension``)."""
    return ToolDescriptor.model_validate(
        {
            "tool_id": tool_id,
            "name": tool_id,
            "schema_version": 2,
            "input_schema": {"type": "object"},
            "output_schema": {"type": "object"},
            "effect": "read",
            "source": "extension",
            "package": "oaf/builtin",
            "package_version": "0.1.2",
            "identity_digest": "sha256:" + "a" * 64,
        }
    )


async def test_a_package_tool_named_files_needs_no_git_setting(harness: RealAgentsHarness) -> None:
    """OpenAgenticFramework#740: ``files.save_artifact`` is a package tool that stores a run file
    through M18 and needs no checkout, so the S10-6 rule (a ``files.*`` or ``git.*`` tool needs the
    ``git`` setting) is about the built-in checkout tools, not about the id's prefix. The control
    is the same draft with ``files.write`` added: still refused, and on the built-in's index."""
    save = _platform_package_tool("files.save_artifact")
    harness.service = PostgresAgents(
        harness.engine,
        harness.audit,
        harness.m01.authorizer,
        harness.models,
        harness.engines,
        tools=StaticToolCatalogue((*BUILTIN_TOOLS, save)),
        connections=harness.connections,
        pins=harness.pins,
        clock=harness.now,
    )
    web_and_save = [AgentToolChoice(tool_id="files.save_artifact")]
    ctx, agent_id, revision = await _draft(harness, tools=web_and_save, settings=None)
    published = await harness.service.publish_agent(ctx, agent_id, revision)
    assert [
        (t.pin.tool_id, t.pin.schema_version, t.pin.package) for t in published.definition.tools
    ] == [("files.save_artifact", 2, "oaf/builtin")]
    assert published.definition.bound_connection_ids == frozenset()

    with_write = [
        AgentToolChoice(tool_id="files.save_artifact"),
        AgentToolChoice(tool_id="files.write"),
    ]
    ctx, agent_id, revision = await _draft(harness, tools=with_write, settings=None)
    refused = await _refusal(harness, ctx, agent_id, revision)
    assert (refused.code, refused.details) == ("agent.setting_unsupported", {"setting": "tools[1]"})


async def test_a_test_run_of_a_package_files_tool_needs_no_git_setting(
    harness: RealAgentsHarness,
) -> None:
    """The customer's path in #740 is the test run the assistant asks for, which freezes the draft
    through the same resolution as publish: refused there with ``tools[1]`` before the fix."""
    save = _platform_package_tool("files.save_artifact")
    harness.service = PostgresAgents(
        harness.engine,
        harness.audit,
        harness.m01.authorizer,
        harness.models,
        harness.engines,
        tools=StaticToolCatalogue((*BUILTIN_TOOLS, save)),
        connections=harness.connections,
        pins=harness.pins,
        clock=harness.now,
    )
    ctx, agent_id, _ = await _draft(
        harness, tools=[AgentToolChoice(tool_id="files.save_artifact")], settings=None
    )
    snapshot = await harness.service.freeze_draft_for_test(ctx, agent_id)
    frozen = await harness.service.get_test_snapshot(ctx, snapshot)
    assert [(t.pin.tool_id, t.pin.package) for t in frozen.tools] == [
        ("files.save_artifact", "oaf/builtin")
    ]


async def test_publish_refuses_a_connection_tool_without_a_bound_connection_of_its_kind(
    harness: RealAgentsHarness,
) -> None:
    """A tool that acts through a ``github_token`` connection needs the bound connection to be
    one. The built-in catalogue's only such tool is also a ``git.*`` tool, which the checkout
    rule refuses first, so this rule is measured with a catalogue holding one more tool that
    needs the connection and no checkout -- the shape phase 3's tools will have.
    """
    extra = BUILTIN_TOOLS[0].model_copy(
        update={"tool_id": "issues.comment", "name": "Comment", "connection_kind": "github_token"}
    )
    catalogue = StaticToolCatalogue((*BUILTIN_TOOLS, extra))
    harness.service = PostgresAgents(
        harness.engine,
        harness.audit,
        harness.m01.authorizer,
        harness.models,
        harness.engines,
        tools=catalogue,
        connections=harness.connections,
        pins=harness.pins,
        clock=harness.now,
    )
    choice = [AgentToolChoice(tool_id="issues.comment")]
    ctx, agent_id, revision = await _draft(harness, tools=choice, settings=None)
    refused = await _refusal(harness, ctx, agent_id, revision)
    assert (refused.code, refused.details) == ("agent.setting_unsupported", {"setting": "tools[0]"})

    connection = harness.connections.add()
    revision = await _redraft(harness, ctx, agent_id, revision, engine_settings=_git(connection))
    published = await harness.service.publish_agent(ctx, agent_id, revision)
    assert published.definition.bound_connection_ids == frozenset({connection})


async def test_publish_refuses_a_git_connection_of_another_kind(
    harness: RealAgentsHarness,
) -> None:
    """Slice 2's ``git`` setting names a ``github_token`` connection and nothing else; any other
    kind is ``agent.setting_unsupported`` on the setting, and is never bound."""
    other = harness.connections.add(kind="slack_token")
    ctx, agent_id, revision = await _draft(harness, tools=_tools(), settings=_git(other))
    refused = await _refusal(harness, ctx, agent_id, revision)
    assert (refused.code, refused.details) == (
        "agent.setting_unsupported",
        {"setting": "engine_settings.git"},
    )
    good = harness.connections.add()
    revision = await _redraft(harness, ctx, agent_id, revision, engine_settings=_git(good))
    assert (await harness.service.publish_agent(ctx, agent_id, revision)).version == 1


async def test_publish_refuses_a_git_connection_the_publisher_cannot_use(
    harness: RealAgentsHarness,
) -> None:
    """M5's ``check_usable`` decides (6.1): a connection the publisher may not use is
    ``connection.use_forbidden``, and one the tenant does not have is ``connection.not_found`` --
    both M5's own answers, passed through, and nothing is frozen for either."""
    forbidden = harness.connections.add(usable=False)
    ctx, agent_id, revision = await _draft(harness, tools=_tools(), settings=_git(forbidden))
    refused = await _refusal(harness, ctx, agent_id, revision)
    assert (refused.code, refused.status) == ("connection.use_forbidden", 403)

    revision = await _redraft(
        harness, ctx, agent_id, revision, engine_settings=_git("conn_" + "0" * 32)
    )
    assert (await _refusal(harness, ctx, agent_id, revision)).code == "connection.not_found"

    harness.connections.usable.add(forbidden)
    revision = await _redraft(harness, ctx, agent_id, revision, engine_settings=_git(forbidden))
    assert (await harness.service.publish_agent(ctx, agent_id, revision)).version == 1


@pytest.mark.parametrize(
    "value",
    [
        {"connection_id": "conn_x"},  # no base_ref
        {"base_ref": "main"},  # no connection
        {"connection_id": "conn_x", "base_ref": "main", "token": "x"},  # an extra key
        {"connection_id": "conn_x", "base_ref": "--upload-pack=touch /tmp/x"},  # an option
        {"connection_id": "conn_x", "base_ref": "main..other"},
        {"connection_id": "conn_x", "base_ref": "main lock"},
        {"connection_id": "conn_x", "base_ref": ""},
        "conn_x",
    ],
)
async def test_publish_refuses_a_malformed_git_setting(
    harness: RealAgentsHarness, value: object
) -> None:
    """The ``git`` value reaches ``git clone`` in the box as a ref, so anything but
    ``{connection_id, base_ref}`` with a plain ref name is refused on the setting and never
    frozen; M5 is not asked about a setting that is not well formed."""
    ctx, agent_id, revision = await _draft(
        harness, tools=None, settings=AgentEngineSettings(git=value)
    )
    refused = await _refusal(harness, ctx, agent_id, revision)
    assert (refused.code, refused.details) == (
        "agent.setting_unsupported",
        {"setting": "engine_settings.git"},
    )
    assert harness.connections.checked == []


async def test_publish_with_git_on_an_engine_without_it_is_the_engines_refusal(
    harness: RealAgentsHarness,
) -> None:
    """``minimal@1.0.0`` in this harness supports no ``git`` setting: M7's own check refuses it
    before any tool or connection is looked at, answered as the agent's refusal naming it."""
    connection = harness.connections.add()
    ctx, agent_id, revision = await _draft(harness, tools=_tools(), settings=_git(connection))
    revision = await _redraft(
        harness,
        ctx,
        agent_id,
        revision,
        engine=EngineChoice(engine_id=MINIMAL.engine_id, version=MINIMAL.version),
    )
    refused = await _refusal(harness, ctx, agent_id, revision)
    assert (refused.code, refused.details["settings"]) == ("agent.setting_unsupported", ["git"])
    assert harness.connections.checked == []


# ---------------------------------------------------------------- the draft


async def test_a_draft_refuses_a_tool_outside_the_catalogue(harness: RealAgentsHarness) -> None:
    """``updateAgentDraft`` takes tools of the built-in catalogue only: an unknown tool and an
    unknown version of a real one are both ``tool.version_not_found`` (S10-6), a tool named
    twice is ``request.validation``, and none of them changes the draft."""
    ctx, agent_id, revision = await _draft(harness, tools=None, settings=None)
    for tools, code in (
        ([AgentToolChoice(tool_id="shell.exec")], "tool.version_not_found"),
        ([AgentToolChoice(tool_id="files.read", schema_version=9)], "tool.version_not_found"),
        (
            [AgentToolChoice(tool_id="files.read"), AgentToolChoice(tool_id="files.read")],
            "request.validation",
        ),
    ):
        with pytest.raises(ApiError) as caught:
            await harness.service.update_agent_draft(
                ctx, agent_id, revision, AgentDraftChange(tools=tools)
            )
        assert caught.value.code == code, tools
    agent = await harness.service.get_agent(ctx, agent_id)
    assert agent.revision == revision and agent.tools == []

    named = [AgentToolChoice(tool_id="files.read", schema_version=1)]
    agent = await harness.service.update_agent_draft(
        ctx, agent_id, revision, AgentDraftChange(tools=named)
    )
    assert [(t.tool_id, t.schema_version) for t in agent.tools] == [("files.read", 1)]


def _describe(tool_id: str) -> ToolDescriptor:
    return next(t for t in BUILTIN_TOOLS if t.tool_id == tool_id)


def test_the_catalogue_this_file_relies_on() -> None:
    """The facts the refusals above turn on, read from the shipped catalogue rather than assumed:
    exactly one write/act tool, and it is the one that needs a ``github_token`` connection."""
    assert _describe(WRITE_ACT).effect == "write_act"
    assert _describe(WRITE_ACT).connection_kind == "github_token"
    assert all(_describe(t).effect != "write_act" for t in TOOLS if t != WRITE_ACT)


def _catalogue_tool(tool_id: str, *, entry: str | None, kind: str | None) -> ToolDescriptor:
    host = f"{tool_id[-5:]}.example.com"
    return ToolDescriptor.model_validate(
        {
            "tool_id": tool_id,
            "name": tool_id,
            "schema_version": 1,
            "input_schema": {"type": "object"},
            "output_schema": {"type": "object"},
            "effect": "read",
            "connection_kind": kind,
            "hosts": [host],
            "source": "openapi",
            "catalogue_entry": entry,
            "http_call": {
                "method": "GET",
                "path": "/x",
                "server_host": host,
            },
        }
    )


async def test_a_public_catalogue_tool_freezes_its_server_host_as_an_allowed_host(
    harness: RealAgentsHarness,
) -> None:
    """OpenAgenticFramework#598: the runner opens ``free.<host>`` only for a frozen allowed host,
    so a public catalogue tool's server host is frozen with it. A document import's host, and a
    connected catalogue tool's, are not: the builder allows the first, and the second goes through
    its import route."""
    opi = "opi_" + "a" * 32
    public = _catalogue_tool(f"{opi}.pubaa", entry="github", kind=None)
    document = _catalogue_tool(f"{opi}.docbb", entry=None, kind=None)
    connected = _catalogue_tool(f"{opi}.concc", entry="github", kind="github_token")
    harness.service = PostgresAgents(
        harness.engine,
        harness.audit,
        harness.m01.authorizer,
        harness.models,
        harness.engines,
        tools=StaticToolCatalogue((*BUILTIN_TOOLS, public, document, connected)),
        connections=harness.connections,
        pins=harness.pins,
        clock=harness.now,
        platform_names=PLATFORM_NAMES,
    )
    choice = [AgentToolChoice(tool_id=t.tool_id) for t in (public, document)]
    ctx, agent_id, revision = await _draft(harness, tools=choice, settings=None)
    revision = await _redraft(
        harness, ctx, agent_id, revision, allowed_hosts=["feeds.example.org", "pubaa.example.com"]
    )
    frozen = (await harness.service.publish_agent(ctx, agent_id, revision)).definition
    # The builder's own hosts first, as written; the catalogue host once, though typed too.
    assert frozen.allowed_hosts == ("feeds.example.org", "pubaa.example.com")

    ctx, agent_id, revision = await _draft(harness, tools=choice, settings=None)
    frozen = (await harness.service.publish_agent(ctx, agent_id, revision)).definition
    assert frozen.allowed_hosts == ("pubaa.example.com",)  # never the document import's host

    connection = harness.connections.add()
    ctx, agent_id, revision = await _draft(
        harness, tools=[AgentToolChoice(tool_id=connected.tool_id)], settings=_git(connection)
    )
    frozen = (await harness.service.publish_agent(ctx, agent_id, revision)).definition
    assert frozen.allowed_hosts == ()


def _with_assistant_tool(harness: RealAgentsHarness) -> StaticToolCatalogue:
    """The harness over a catalogue that also holds one ``oaf/assistant`` tool."""
    own = BUILTIN_TOOLS[0].model_copy(
        update={
            "tool_id": "agents.list",
            "name": "List agents",
            "source": "extension",
            "package": "oaf/assistant",
            "package_version": "1.0.0",
            "identity_digest": "sha256:" + "a" * 64,
        }
    )
    return StaticToolCatalogue((*BUILTIN_TOOLS, own))


def _service_over(harness: RealAgentsHarness, catalogue: StaticToolCatalogue) -> PostgresAgents:
    return PostgresAgents(
        harness.engine,
        harness.audit,
        harness.m01.authorizer,
        harness.models,
        harness.engines,
        tools=catalogue,
        connections=harness.connections,
        pins=harness.pins,
        clock=harness.now,
    )


_ASSISTANT_ONLY = {
    "setting": "tools[1]",
    "reason": "assistant_only",
    "tool_id": "agents.list",
    "tool_name": "List agents",
}


async def test_a_draft_refuses_the_assistants_own_tool(harness: RealAgentsHarness) -> None:
    """oaf-api#175: a tool of ``oaf/assistant`` runs only in an assistant conversation, so an agent
    cannot be given one, at a named version or at the newest; the other tools still save."""
    harness.service = _service_over(harness, _with_assistant_tool(harness))
    ctx, agent_id, revision = await _draft(harness, tools=None, settings=None)
    for version in (None, 1):
        with pytest.raises(ApiError) as caught:
            await _redraft(
                harness,
                ctx,
                agent_id,
                revision,
                tools=[
                    AgentToolChoice(tool_id="files.list"),
                    AgentToolChoice(tool_id="agents.list", schema_version=version),
                ],
            )
        assert (caught.value.code, caught.value.status) == ("agent.setting_unsupported", 400)
        assert caught.value.details == _ASSISTANT_ONLY
    assert (await harness.service.get_agent(ctx, agent_id)).revision == revision

    await _redraft(harness, ctx, agent_id, revision, tools=[AgentToolChoice(tool_id="files.list")])


async def test_publish_refuses_the_assistants_own_tool_a_draft_already_holds(
    harness: RealAgentsHarness,
) -> None:
    """A draft written before the check holds the tool: publish refuses it by name, and the same
    draft publishes once the tool is taken out. The older draft is made by saving the tool while
    the catalogue calls it a built-in."""
    before = BUILTIN_TOOLS[0].model_copy(update={"tool_id": "agents.list", "name": "List agents"})
    harness.service = _service_over(harness, StaticToolCatalogue((*BUILTIN_TOOLS, before)))
    ctx, agent_id, revision = await _draft(
        harness,
        tools=[AgentToolChoice(tool_id="files.list"), AgentToolChoice(tool_id="agents.list")],
        settings=_git(harness.connections.add()),  # what ``files.list`` needs
    )

    harness.service = _service_over(harness, _with_assistant_tool(harness))
    refused = await _refusal(harness, ctx, agent_id, revision)
    assert (refused.code, refused.details) == ("agent.setting_unsupported", _ASSISTANT_ONLY)

    revision = await _redraft(
        harness, ctx, agent_id, revision, tools=[AgentToolChoice(tool_id="files.list")]
    )
    published = await harness.service.publish_agent(ctx, agent_id, revision)
    assert [t.pin.tool_id for t in published.definition.tools] == ["files.list"]
