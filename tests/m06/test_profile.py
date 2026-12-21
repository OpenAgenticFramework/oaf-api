# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The rest of the agent profile and the remaining publish checks (oaf-api#47, slice 3)."""

from datetime import UTC, datetime
from typing import Any

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m04_providers import ModelDefaults, ModelRef
from oaf_kernel.contracts.m06_agents import ChangedElement
from oaf_kernel.contracts.m07_engines import EngineDescriptor
from oaf_kernel.contracts.m09_orchestrator import ChangeRisk, LedgerEntry
from oaf_kernel.definitions import ToolPin
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id, to_uuid
from oaf_kernel.pagination import PageParams
from oaf_kernel.providers.types import ModelCapabilities

from oaf_api.m06_agents import service as service_module
from oaf_api.m06_agents.routes import _language
from oaf_api.m06_agents.specialisations import SPECIALISATIONS
from oaf_api.m06_agents.types import (
    AgentDraftChange,
    AgentModelChoice,
    AgentToolChoice,
    DraftExample,
    EngineChoice,
)
from oaf_api.settings import Settings, platform_service_names
from tests.m06.harness import (
    MINIMAL,
    MINIMAL_GIT,
    PLATFORM_NAMES,
    STUB_MODEL,
    STUB_PROVIDER,
    STUB_TOOLS_MODEL,
    RealAgentsHarness,
)

#: An engine that takes a reasoning strategy as a setting (M07 ruling 2).
REASONING_ENGINE = EngineDescriptor(
    engine_id="reasoning",
    version="1.0.0",
    image_digest="sha256:" + "f" * 64,
    supported_settings=frozenset({"reasoning_strategy"}),
    supported_provider_protocols=frozenset({"openai_chat", "anthropic_messages"}),
)
CAPABLE = ModelCapabilities(tools=True, structured_output_native=True, reasoning_modes=["high"])


async def _error(awaitable: object) -> ApiError | None:
    try:
        await awaitable  # type: ignore[misc]
    except ApiError as exc:
        return exc
    return None


async def _draft(
    harness: RealAgentsHarness,
    ctx: TenantContext,
    *,
    model: str = STUB_MODEL,
    provider: str = STUB_PROVIDER,
    **fields: Any,
) -> str:
    agent = await harness.service.create_agent(ctx, "A", None)
    await harness.service.update_agent_draft(
        ctx,
        agent.id,
        agent.revision,
        AgentDraftChange(
            prompt="p",
            model=AgentModelChoice(provider_id=provider, model_name=model),
            **{
                "engine": EngineChoice(engine_id=MINIMAL.engine_id, version=MINIMAL.version),
                **fields,
            },
        ),
    )
    return agent.id


async def _edit(
    harness: RealAgentsHarness, ctx: TenantContext, agent_id: str, **fields: Any
) -> None:
    revision = (await harness.service.get_agent(ctx, agent_id)).revision
    await harness.service.update_agent_draft(ctx, agent_id, revision, AgentDraftChange(**fields))


async def _publish(harness: RealAgentsHarness, ctx: TenantContext, agent_id: str) -> Any:
    revision = (await harness.service.get_agent(ctx, agent_id)).revision
    return await harness.service.publish_agent(ctx, agent_id, revision)


# ------------------------------------------------------------------------- specialisations


async def test_the_five_specialisations_are_listed_in_both_languages(
    harness: RealAgentsHarness,
) -> None:
    ctx = await harness.context("t1", "session", "builder")
    page = await harness.service.list_specialisations(ctx)
    assert [s.id for s in page.items] == [
        "tooling",
        "reasoning",
        "conversational",
        "data_extractor",
        "coding",
    ]
    for item in page.items:
        for text in (item.en, item.es):
            assert text.name and text.prompt and text.guidelines and text.examples
        assert item.en.prompt != item.es.prompt, item.id


@pytest.mark.parametrize("language", ["en", "es"])
async def test_a_specialisation_seeds_the_new_draft_in_its_language(
    harness: RealAgentsHarness, language: str
) -> None:
    ctx = await harness.context("t1", "session", "builder")
    listed = {s.id: s for s in (await harness.service.list_specialisations(ctx)).items}
    expected = getattr(listed["coding"], language)
    agent = await harness.service.create_agent(ctx, "Coder", "coding", language=language)
    assert agent.specialisation == "coding"
    assert (agent.prompt, agent.guidelines) == (expected.prompt, expected.guidelines)
    assert agent.examples == expected.examples


async def test_an_unknown_specialisation_creates_nothing(harness: RealAgentsHarness) -> None:
    ctx = await harness.context("t1", "session", "builder")
    refused = await _error(harness.service.create_agent(ctx, "A", "astrologer"))
    assert refused is not None and refused.code == "agent.specialisation_not_found"
    assert harness.su.execute("SELECT count(*) FROM m06_agents.agents").fetchone() == (0,)


async def test_an_unknown_specialisation_is_told_which_ones_exist(
    harness: RealAgentsHarness,
) -> None:
    """The refusal names every shipped id, compared against the shipped tuple itself.

    Measured on glue#76: 66 refusals in one run, each carrying the code and nothing else, with the
    same rejected value every time. oaf-api#573 put the ids in the published document, which helps a
    caller before it asks; this is for the one already refused.

    **Compared against ``SPECIALISATIONS`` rather than a list typed here**, so adding a
    specialisation that the refusal does not mention fails this test rather than going unnoticed --
    the same reason #573 compares the advertised ids for equality instead of containment.
    """
    ctx = await harness.context("t1", "session", "builder")
    refused = await _error(harness.service.create_agent(ctx, "A", "astrologer"))
    assert refused is not None
    assert refused.details == {"accepted": [known.id for known in SPECIALISATIONS]}


def test_the_request_language_follows_the_quality_values() -> None:
    assert _language("es-CL,es;q=0.9,en;q=0.5") == "es"
    assert _language("es") == "es"
    assert _language("en-US,es;q=0.9") == "en"
    assert _language("es;q=0.1, en;q=0.9") == "en"  # weight, not order
    assert _language("fr, es;q=0.4") == "es"  # neither shipped language first: the one named
    assert _language("en;q=0, es") == "es"  # q=0 excludes
    assert _language("es;q=0") == "en"
    assert _language("es;q=oops, en;q=0.2") == "en"  # an unreadable weight counts as 0
    assert _language(None) == "en"


def test_the_platform_names_are_every_service_host_and_the_extra_ones() -> None:
    settings = Settings(
        database_url=None,
        database_password_file=None,
        env="dev",
        platform_service_names_extra="Proxy.internal-net.example, ",
    )
    names = platform_service_names(settings)
    assert {"auth", "runner", "orchestrator", "triggers", "api", "proxy.internal-net.example"} <= (
        names
    )
    assert "" not in names


# ------------------------------------------------------------------------- new-agent defaults


async def test_a_new_agent_takes_the_tenants_model_and_the_default_limits(
    harness: RealAgentsHarness,
) -> None:
    """Gaps 4: 50 steps, and a run time left to the default of the agent's kind, which the
    frozen definition resolves: 15 minutes one-shot, 24 hours once the draft is long-lived."""
    harness.models.defaults = ModelDefaults(
        new_agent_model=ModelRef(provider_id=STUB_PROVIDER, model_name=STUB_MODEL)
    )
    ctx = await harness.context("t1", "session", "builder")
    agent = await harness.service.create_agent(ctx, "A", None)
    assert agent.model == AgentModelChoice(provider_id=STUB_PROVIDER, model_name=STUB_MODEL)
    assert (agent.max_steps, agent.max_run_time) == (50, None)
    published = await _publish(harness, ctx, agent.id)
    limits = published.definition.limits
    assert (limits.max_steps, limits.max_run_time_s, limits.idle_pause_s) == (50, 900, 600)
    other = await harness.service.create_agent(ctx, "B", None)
    await _edit(harness, ctx, other.id, long_lived=True, idle_pause=120)
    frozen = (await _publish(harness, ctx, other.id)).definition
    assert frozen.long_lived is True
    assert (frozen.limits.max_run_time_s, frozen.limits.idle_pause_s) == (86_400, 120)


# ------------------------------------------------------------------------- fallback lists


async def test_use_tenant_freezes_the_tenants_order_as_it_is_at_publish(
    harness: RealAgentsHarness,
) -> None:
    spare = new_id("prv")
    harness.models.add(spare, "spare", capabilities=CAPABLE)
    harness.models.defaults = ModelDefaults(
        fallback_order=[ModelRef(provider_id=spare, model_name="spare")]
    )
    ctx = await harness.context("t1", "session", "builder")
    agent = await _draft(harness, ctx)
    assert (await harness.service.get_agent(ctx, agent)).fallback == "use_tenant"
    model = (await _publish(harness, ctx, agent)).definition.model
    assert [(m.provider_id, m.model_name) for m in model.fallback] == [(spare, "spare")]
    assert model.provider_ids == frozenset({STUB_PROVIDER, spare})
    assert harness.pins.held[-1] == sorted({STUB_PROVIDER, spare})


async def test_a_fallback_model_must_exist_and_speak_what_the_engine_speaks(
    harness: RealAgentsHarness,
) -> None:
    ctx = await harness.context("t1", "session", "builder")
    other = new_id("prv")
    agent = await _draft(
        harness, ctx, fallback=[AgentModelChoice(provider_id=other, model_name="gone")]
    )
    refused = await _error(_publish(harness, ctx, agent))
    # A provider the tenant does not have: M4 answers for the provider before the model
    # (``_load`` first), which the stub now does too (OpenAgenticFramework#573).
    assert refused is not None and refused.code == "provider.not_found"
    harness.models.add(other, "gone")
    harness.models.protocols[other] = "bedrock_converse"
    refused = await _error(_publish(harness, ctx, agent))
    assert refused is not None and refused.code == "engine.provider_unsupported"
    assert refused.details["provider"] == other
    harness.models.protocols[other] = "anthropic_messages"
    frozen = (await _publish(harness, ctx, agent)).definition
    assert [m.model_name for m in frozen.model.fallback] == ["gone"]


# ------------------------------------------------------------------------- model capabilities


async def test_an_output_schema_needs_structured_output_on_every_model_that_may_answer(
    harness: RealAgentsHarness,
) -> None:
    """Section 3 *Publish*: structured output when an output schema is set, on the pinned model
    and on each fallback, because a fallback answers in its place."""
    capable, weak = new_id("prv"), new_id("prv")
    harness.models.add(capable, "capable", capabilities=CAPABLE)
    harness.models.add(weak, "weak", capabilities=ModelCapabilities())
    ctx = await harness.context("t1", "session", "builder")
    schema = {"type": "object", "properties": {"answer": {"type": "string"}}}
    agent = await _draft(harness, ctx, output_schema=schema)
    refused = await _error(_publish(harness, ctx, agent))
    assert refused is not None and refused.code == "agent.model_lacks_capability"
    assert refused.details == {"capability": "structured_output", "model": STUB_MODEL}
    await _edit(
        harness,
        ctx,
        agent,
        model=AgentModelChoice(provider_id=capable, model_name="capable"),
        fallback=[AgentModelChoice(provider_id=weak, model_name="weak")],
    )
    refused = await _error(_publish(harness, ctx, agent))
    assert refused is not None and refused.details["model"] == "weak"
    await _edit(harness, ctx, agent, fallback=[])
    frozen = (await _publish(harness, ctx, agent)).definition
    assert frozen.output_schema == schema


async def test_an_output_schema_publishes_on_a_model_with_tool_calling_and_no_native_mode(
    harness: RealAgentsHarness,
) -> None:
    """glue#76: the kernel answers an output schema on every provider, natively or with one forced
    tool call (ADR 0001 rule 4), so tool calling is enough. The catalogue marks no Anthropic model
    and nothing behind OpenRouter native, and the lead extractor's test run was refused
    ``agent.model_lacks_capability`` on ``anthropic/claude-haiku-5.5``, a schema it can
    answer."""
    tool_only = new_id("prv")
    harness.models.add(tool_only, "tool-only", capabilities=ModelCapabilities(tools=True))
    ctx = await harness.context("t1", "session", "builder")
    schema = {"type": "object", "properties": {"answer": {"type": "string"}}}
    agent = await _draft(
        harness,
        ctx,
        output_schema=schema,
        model="tool-only",
        provider=tool_only,
    )
    frozen = (await _publish(harness, ctx, agent)).definition
    assert frozen.output_schema == schema


async def test_an_output_schema_publishes_on_a_model_with_native_mode_and_no_tool_calling(
    harness: RealAgentsHarness,
) -> None:
    """M06 amendment 2026-11-25 (oaf-api#587): native structured output **or** tool calling meets an
    output schema. This is the other half of the ``or``: a native model without tool calling."""
    native_only = new_id("prv")
    harness.models.add(
        native_only, "native-only", capabilities=ModelCapabilities(structured_output_native=True)
    )
    ctx = await harness.context("t1", "session", "builder")
    schema = {"type": "object", "properties": {"answer": {"type": "string"}}}
    agent = await _draft(
        harness,
        ctx,
        output_schema=schema,
        model="native-only",
        provider=native_only,
    )
    frozen = (await _publish(harness, ctx, agent)).definition
    assert frozen.output_schema == schema


async def test_tools_need_tool_calling_on_each_fallback_too(harness: RealAgentsHarness) -> None:
    harness.add_tool("oaf.lookup", 1)
    ctx = await harness.context("t1", "session", "builder")
    agent = await _draft(
        harness,
        ctx,
        model=STUB_TOOLS_MODEL,
        tools=[AgentToolChoice(tool_id="oaf.lookup")],
        fallback=[AgentModelChoice(provider_id=STUB_PROVIDER, model_name=STUB_MODEL)],
    )
    refused = await _error(_publish(harness, ctx, agent))
    assert refused is not None and refused.code == "agent.model_lacks_capability"
    assert refused.details == {"capability": "tools", "model": STUB_MODEL}


async def test_a_reasoning_strategy_is_a_mode_of_the_model(harness: RealAgentsHarness) -> None:
    ctx = await harness.context("t1", "session", "builder")
    agent = await _draft(harness, ctx, reasoning_strategy="high")
    refused = await _error(_publish(harness, ctx, agent))
    assert refused is not None and refused.code == "agent.setting_unsupported"
    assert refused.details["settings"] == ["reasoning_strategy"]  # MINIMAL does not list it


# ------------------------------------------------------------------------- connections and labels


async def test_the_draft_connections_are_checked_and_bound_at_publish(
    harness: RealAgentsHarness,
) -> None:
    ctx = await harness.context("t1", "session", "builder")
    theirs = harness.connections.add(usable=False)
    agent = await _draft(harness, ctx, connections=[theirs])
    refused = await _error(_publish(harness, ctx, agent))
    assert refused is not None and refused.code == "connection.use_forbidden"
    enters = harness.connections.add(enters_box=True)
    await _edit(harness, ctx, agent, connections=[enters], runner_labels=["edge"])
    refused = await _error(_publish(harness, ctx, agent))
    assert refused is not None and refused.code == "connection.enters_box_on_remote_runner"
    await _edit(harness, ctx, agent, runner_labels=[])
    frozen = (await _publish(harness, ctx, agent)).definition
    assert frozen.bound_connection_ids == frozenset({enters})
    assert frozen.runner_labels == frozenset()


@pytest.mark.parametrize(
    ("field", "value", "detail"),
    [
        ("connections", ["conn_nope"], "connections[0]"),
        ("runner_labels", ["Edge Box"], "runner_labels[0]"),
        ("fallback", [{"provider_id": "nope", "model_name": "m"}], "fallback[0]"),
    ],
)
async def test_a_draft_write_refuses_a_malformed_reference(
    harness: RealAgentsHarness, field: str, value: Any, detail: str
) -> None:
    ctx = await harness.context("t1", "session", "builder")
    agent = await _draft(harness, ctx)
    revision = (await harness.service.get_agent(ctx, agent)).revision
    refused = await _error(
        harness.service.update_agent_draft(
            ctx, agent, revision, AgentDraftChange.model_validate({field: value})
        )
    )
    assert refused is not None and refused.code == "request.validation"
    assert refused.details == {"field": detail}


# ------------------------------------------------------------------------- allowed hosts


async def test_allowed_hosts_are_checked_at_the_write_and_again_at_publish(
    harness: RealAgentsHarness,
) -> None:
    ctx = await harness.context("t1", "session", "builder")
    agent = await _draft(harness, ctx)
    revision = (await harness.service.get_agent(ctx, agent)).revision
    refused = await _error(
        harness.service.update_agent_draft(
            ctx, agent, revision, AgentDraftChange(allowed_hosts=["10.0.0.8"])
        )
    )
    assert refused is not None and refused.code == "agent.allowed_host_invalid"
    await _edit(harness, ctx, agent, allowed_hosts=["API.Example.com", "api.example.com"])
    assert (await harness.service.get_agent(ctx, agent)).allowed_hosts == ["api.example.com"]
    # A row that holds a host no write would take (planted behind the wall) is refused at
    # publish, which checks every host again.
    harness.su.execute(
        "UPDATE m06_agents.agents SET allowed_hosts = '[\"169.254.169.254\"]'::jsonb WHERE id = %s",
        (harness.row_id(agent),),
    )
    refused = await _error(_publish(harness, ctx, agent))
    assert refused is not None and refused.code == "agent.allowed_host_invalid"
    assert harness.version_count(harness.row_id(agent)) == 0


# ------------------------------------------------------------------------- audit and pins


async def test_turning_off_approval_or_marking_a_tool_safe_is_audited_once(
    harness: RealAgentsHarness,
) -> None:
    harness.add_tool("oaf.lookup", 1)
    ctx = await harness.context("t1", "session", "builder")
    agent = await _draft(harness, ctx, model=STUB_TOOLS_MODEL)
    flags = [AgentToolChoice(tool_id="oaf.lookup", approval_off=True, safe_after_untrusted=True)]
    await _edit(harness, ctx, agent, tools=flags)
    await _edit(harness, ctx, agent, tools=flags, prompt="again")  # unchanged flags: no entry
    actions = harness.audit_actions("t1")
    assert actions.count("agents.tool.approval_off") == 1
    assert actions.count("agents.tool.safe_after_untrusted") == 1


async def test_a_newer_tool_version_is_offered_and_never_applied(
    harness: RealAgentsHarness,
) -> None:
    """The done-when of oaf-api#47: a published version's pin does not move when a newer
    schema version of its tool is registered; ``getAgentNewerVersions`` offers the newer one."""
    harness.add_tool("oaf.lookup", 1)
    ctx = await harness.context("t1", "session", "builder")
    agent = await _draft(
        harness,
        ctx,
        model=STUB_TOOLS_MODEL,
        tools=[AgentToolChoice(tool_id="oaf.lookup", schema_version=1)],
    )
    published = await _publish(harness, ctx, agent)
    before = harness.stored_definition(harness.row_id(agent), 1)
    harness.add_tool("oaf.lookup", 2)
    assert harness.stored_definition(harness.row_id(agent), 1) == before
    newer = await harness.service.newer_versions_of_draft(ctx, agent)
    assert [(t.tool_id, t.pinned, t.newer) for t in newer.tools] == [("oaf.lookup", 1, 2)]
    assert [t.pin.schema_version for t in published.definition.tools] == [1]


async def test_an_allowed_host_never_names_an_installation_service(
    harness: RealAgentsHarness,
) -> None:
    """``platform.example.net`` is one of the harness's platform names (``PLATFORM_NAMES``): it
    and any name under it are refused, while a public name is taken."""
    ctx = await harness.context("t1", "session", "builder")
    agent = await _draft(harness, ctx)
    for host in ("platform.example.net", "billing.platform.example.net"):
        revision = (await harness.service.get_agent(ctx, agent)).revision
        refused = await _error(
            harness.service.update_agent_draft(
                ctx, agent, revision, AgentDraftChange(allowed_hosts=[host])
            )
        )
        assert refused is not None and refused.code == "agent.allowed_host_invalid", host
    await _edit(harness, ctx, agent, allowed_hosts=["example.net"])


async def test_with_no_platform_names_allowed_hosts_are_refused_not_unchecked(
    harness: RealAgentsHarness,
) -> None:
    """Fail closed: a service that does not know the installation's names takes no allowed host
    at all (``platform.unavailable``), rather than checking against an empty list. An agent with
    no allowed hosts is unaffected."""
    harness.service._platform_names = frozenset()
    ctx = await harness.context("t1", "session", "builder")
    agent = await _draft(harness, ctx)
    revision = (await harness.service.get_agent(ctx, agent)).revision
    refused = await _error(
        harness.service.update_agent_draft(
            ctx, agent, revision, AgentDraftChange(allowed_hosts=["api.example.com"])
        )
    )
    assert refused is not None and refused.code == "platform.unavailable"
    assert (await _publish(harness, ctx, agent)).version == 1


async def test_a_reasoning_strategy_must_be_a_mode_of_every_model_that_may_answer(
    harness: RealAgentsHarness,
) -> None:
    capable, plain = new_id("prv"), new_id("prv")
    harness.models.add(capable, "capable", capabilities=CAPABLE)
    harness.models.add(plain, "plain", capabilities=ModelCapabilities(tools=True))
    harness.engines.descriptors_ = (*harness.engines.descriptors_, REASONING_ENGINE)
    ctx = await harness.context("t1", "session", "builder")
    agent = await _draft(
        harness,
        ctx,
        model="capable",
        provider=capable,
        reasoning_strategy="high",
        engine=EngineChoice(engine_id=REASONING_ENGINE.engine_id, version=REASONING_ENGINE.version),
        fallback=[AgentModelChoice(provider_id=plain, model_name="plain")],
    )
    refused = await _error(_publish(harness, ctx, agent))
    assert refused is not None and refused.code == "agent.model_lacks_capability"
    assert refused.details == {"capability": "reasoning_modes", "model": "plain"}
    await _edit(harness, ctx, agent, fallback=[])
    frozen = (await _publish(harness, ctx, agent)).definition
    assert frozen.model.reasoning_strategy == "high"


async def test_a_tool_flag_audit_commits_with_the_draft_write_or_not_at_all(
    harness: RealAgentsHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The ``agents.tool.approval_off`` entry is written on the draft write's own connection.
    When writing it fails, the draft write rolls back with it: the tools are not saved and the
    revision does not move."""
    harness.add_tool("oaf.lookup", 1)
    ctx = await harness.context("t1", "session", "builder")
    agent = await _draft(harness, ctx, model=STUB_TOOLS_MODEL)
    before = (await harness.service.get_agent(ctx, agent)).revision
    real = harness.audit.record_audit

    async def failing(ctx_: TenantContext, entry: Any) -> None:
        if entry.action == "agents.tool.approval_off":
            raise RuntimeError("the audit write failed")
        await real(ctx_, entry)

    monkeypatch.setattr(harness.audit, "record_audit", failing)
    with pytest.raises(RuntimeError):
        await harness.service.update_agent_draft(
            ctx,
            agent,
            before,
            AgentDraftChange(tools=[AgentToolChoice(tool_id="oaf.lookup", approval_off=True)]),
        )
    after = await harness.service.get_agent(ctx, agent)
    assert (after.revision, after.tools) == (before, [])


async def test_a_run_credential_never_changes_the_tool_list_or_its_approvals(
    harness: RealAgentsHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """oaf-api#488: a run -- the meta assistant's included -- may not change the tool list, and so
    neither ``approval_off`` nor ``safe_after_untrusted``. The refusal is ``auth.forbidden``,
    audited, and changes nothing; it holds even with run credentials admitted for draft writes,
    as the meta assistant's will be (oaf-api#52). A person keeps the right."""
    harness.add_tool("oaf.lookup", 1)
    ctx = await harness.context("t1", "session", "builder")
    agent = await _draft(harness, ctx, model=STUB_TOOLS_MODEL)
    before = (await harness.service.get_agent(ctx, agent)).revision
    monkeypatch.setitem(
        service_module.KINDS, "update_agent_draft", frozenset({"session", "api_key", "run"})
    )
    run = await harness.context("t1", "run")
    for tools in (
        [AgentToolChoice(tool_id="oaf.lookup", approval_off=True)],
        [AgentToolChoice(tool_id="oaf.lookup", safe_after_untrusted=True)],
        [],
    ):
        refused = await _error(
            harness.service.update_agent_draft(run, agent, before, AgentDraftChange(tools=tools))
        )
        assert refused is not None and refused.code == "auth.forbidden"
    after = await harness.service.get_agent(ctx, agent)
    assert (after.revision, after.tools) == (before, [])
    assert harness.audit_actions("t1").count("agents.tool.change_refused") == 3
    await _edit(
        harness, ctx, agent, tools=[AgentToolChoice(tool_id="oaf.lookup", approval_off=True)]
    )
    assert (await harness.service.get_agent(ctx, agent)).tools[0].approval_off is True


# ------------------------------------------------------------------- the avatar (oaf-api#487)


async def test_an_avatar_is_set_read_and_frozen(harness: RealAgentsHarness) -> None:
    """The agents screen's picture: an M18 file id the draft stores, ``getAgent`` answers and
    publish freezes into the configuration, so a run reads the same picture the builder chose."""
    ctx = await harness.context("t1", "session", "builder")
    agent = await _draft(harness, ctx)
    avatar = harness.files.allow(ctx, new_id("fil"))
    await _edit(harness, ctx, agent, avatar_file_id=avatar)
    assert (await harness.service.get_agent(ctx, agent)).avatar_file_id == avatar
    # Asked of M18 once, under the caller's own context, and only for the write that named it.
    assert harness.files.asked == [(ctx.tenant_id, ctx.actor.id, avatar)]
    published = await _publish(harness, ctx, agent)
    assert published.definition.configuration.avatar_file_id == avatar


async def test_an_avatar_the_caller_cannot_read_is_refused_and_writes_nothing(
    harness: RealAgentsHarness,
) -> None:
    """A file id is not a way to point an agent at a picture its builder cannot see. A file that
    does not exist and one another tenant's user may read are the same answer, which is M18's."""
    ctx = await harness.context("t1", "session", "builder")
    other = await harness.context("t2", "session", "builder")
    agent = await _draft(harness, ctx)
    before = await harness.service.get_agent(ctx, agent)
    for file_id in (new_id("fil"), harness.files.allow(other, new_id("fil")), "not-an-id"):
        refused = await _error(
            harness.service.update_agent_draft(
                ctx, agent, before.revision, AgentDraftChange(avatar_file_id=file_id)
            )
        )
        assert refused is not None
        assert (refused.code, refused.status) == ("file.not_found", 404)
    after = await harness.service.get_agent(ctx, agent)
    assert (after.revision, after.avatar_file_id) == (before.revision, None)


async def test_a_null_avatar_clears_it_and_asks_m18_nothing(harness: RealAgentsHarness) -> None:
    """Clearing names no file, so there is nothing to check; and absent still means unchanged."""
    ctx = await harness.context("t1", "session", "builder")
    agent = await _draft(harness, ctx)
    avatar = harness.files.allow(ctx, new_id("fil"))
    await _edit(harness, ctx, agent, avatar_file_id=avatar)
    await _edit(harness, ctx, agent, purpose="unrelated")
    assert (await harness.service.get_agent(ctx, agent)).avatar_file_id == avatar
    assert harness.files.asked == [(ctx.tenant_id, ctx.actor.id, avatar)]
    await _edit(harness, ctx, agent, avatar_file_id=None)
    assert (await harness.service.get_agent(ctx, agent)).avatar_file_id is None
    assert len(harness.files.asked) == 1


async def test_a_listed_row_carries_the_avatar_get_agent_answers(
    harness: RealAgentsHarness,
) -> None:
    """``listAgents`` answers each agent's ``avatar_file_id`` as ``getAgent`` does, so a list can
    show the picture without opening every agent: with and without one, while a draft, once
    published, and when a published agent's draft names a new picture (``getAgent`` answers the
    draft's, and so does the list)."""
    ctx = await harness.context("t1", "session", "builder")
    plain = await _draft(harness, ctx)
    pictured = await _draft(harness, ctx)
    first = harness.files.allow(ctx, new_id("fil"))
    await _edit(harness, ctx, pictured, avatar_file_id=first)

    async def listed() -> dict[str, str | None]:
        page = await harness.service.list_agents(ctx, None, None, PageParams(limit=50))
        return {a.id: a.avatar_file_id for a in page.items}

    async def opened(agent_id: str) -> str | None:
        return (await harness.service.get_agent(ctx, agent_id)).avatar_file_id

    assert await listed() == {plain: None, pictured: first}
    assert await listed() == {plain: await opened(plain), pictured: await opened(pictured)}

    await _publish(harness, ctx, plain)
    await _publish(harness, ctx, pictured)
    assert await listed() == {plain: None, pictured: first}

    second = harness.files.allow(ctx, new_id("fil"))
    await _edit(harness, ctx, pictured, avatar_file_id=second)
    after = await harness.service.get_agent(ctx, pictured)
    assert (after.state, after.avatar_file_id) == ("published", second)
    assert await listed() == {plain: await opened(plain), pictured: second}


async def test_with_no_m18_bound_an_avatar_is_refused_not_unchecked(
    harness: RealAgentsHarness,
) -> None:
    """Fail closed: "I could not ask M18" is not "the caller may read this file"."""
    ctx = await harness.context("t1", "session", "builder")
    agent = await _draft(harness, ctx)
    revision = (await harness.service.get_agent(ctx, agent)).revision
    harness.service = service_module.PostgresAgents(
        harness.engine,
        harness.audit,
        harness.m01.authorizer,
        harness.models,
        harness.engines,
        tools=harness.tools,
        connections=harness.connections,
        pins=harness.pins,
        platform_names=PLATFORM_NAMES,
        clock=harness.now,
    )
    refused = await _error(
        harness.service.update_agent_draft(
            ctx, agent, revision, AgentDraftChange(avatar_file_id=new_id("fil"))
        )
    )
    assert refused is not None and (refused.code, refused.status) == ("platform.unavailable", 503)
    after = await harness.service.get_agent(ctx, agent)
    assert (after.revision, after.avatar_file_id) == (revision, None)


# --------------------------------------------------------- the engine catalogue (oaf-api#487)


async def test_the_release_engines_are_listed_with_what_each_supports(
    harness: RealAgentsHarness,
) -> None:
    """``listEngines``: the descriptor file's own order, every set sorted, and the three flags a
    screen needs. The settings listed are exactly what publish admits in ``engine_settings``."""
    harness.engines.descriptors_ = (MINIMAL, MINIMAL_GIT)
    ctx = await harness.context("t1", "session", "builder")
    page = await harness.service.list_engines(ctx)
    assert page.next_cursor is None
    assert [(e.engine_id, e.version) for e in page.items] == [
        (MINIMAL.engine_id, MINIMAL.version),
        (MINIMAL_GIT.engine_id, MINIMAL_GIT.version),
    ]
    first, git = page.items
    assert first.supported_settings == ["max_turns"]
    assert first.supported_provider_protocols == ["anthropic_messages", "openai_chat"]
    assert (first.needs_workspace, first.needs_git_checkout, first.can_resume) == (
        False,
        False,
        False,
    )
    assert git.supported_settings == ["git"]
    assert (git.needs_workspace, git.needs_git_checkout) == (True, True)
    # The image digest is a pin the box resolves, not something a person chooses: never served.
    assert "image_digest" not in git.model_dump()


async def test_a_release_naming_no_engine_lists_none_rather_than_failing(
    harness: RealAgentsHarness,
) -> None:
    """A process started with no descriptor file holds no engine, and ``publishAgent`` answers
    ``engine.not_found``. The catalogue says the same thing: an empty list, not a 500."""
    harness.engines.descriptors_ = ()
    ctx = await harness.context("t1", "session", "builder")
    assert (await harness.service.list_engines(ctx)).items == []


async def test_the_engine_catalogue_needs_a_caller_who_may_edit_an_agent(
    harness: RealAgentsHarness,
) -> None:
    """Installation data, the same for every tenant, so the gate is only ``agent.edit`` -- but it
    is a gate: a viewer who may not build an agent is not offered the engines to build one with."""
    viewer = await harness.context("t1", "session", "viewer")
    refused = await _error(harness.service.list_engines(viewer))
    assert refused is not None and refused.status == 403
    job = await harness.context("t1", "job")
    refused = await _error(harness.service.list_engines(job))
    assert refused is not None and refused.code == "auth.credential_kind_not_accepted"


async def test_an_assistant_run_adds_a_tool_but_never_a_switched_off_approval(
    harness: RealAgentsHarness, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The assistant may give a draft a tool; it may never grant an unattended one.

    oaf-api#488 refused every ``tools`` write from a run, which blocked ``agents.add_tool``
    outright -- measured on a live build as 39 x ``PATCH /v1/agents/{id}`` 403, audited
    ``agents.tool.change_refused`` 39 times, the assistant retrying until the provider rejected
    the key and the run died as ``engine.llm_error`` three layers from the cause.

    What that refusal protects is only the two flags: with both false every write/act call still
    opens a ``tool_approval`` for a person, and publish is approved and shows the list. So the
    grant a run must never make is an UNATTENDED tool, not a tool.

    Each refusal is asserted separately, and the flag cases are asserted **per flag and in a
    second list position**, because a guard that reads ``tools[0]`` passes a list whose second
    copy carries the flag -- the same grant.
    """
    harness.add_tool("oaf.lookup", 1)
    harness.add_tool("oaf.fetch", 1)
    ctx = await harness.context("t1", "session", "builder")
    agent = await _draft(harness, ctx, model=STUB_TOOLS_MODEL)
    before = (await harness.service.get_agent(ctx, agent)).revision
    monkeypatch.setitem(
        service_module.KINDS, "update_agent_draft", frozenset({"session", "api_key", "run"})
    )
    plain = await harness.context("t1", "run")
    # The real shape, read off a live refusal rather than assumed: the assistant's calls arrive
    # with ``credential='run'`` and ``source='assistant'`` while the **actor is the person** it
    # acts for (``actor_kind=user``), so the user's own ceiling applies to every one of them. A
    # context whose actor is the run is refused by the authorizer before this guard is reached,
    # which is a fact about the fixture and not about the rule.
    assistant = ctx.model_copy(update={"credential": "run", "source": "assistant"})

    # 1. A run that is not the assistant may not write the list at all -- narrower than
    #    "never its own agent", because on this path the actor is the user the assistant acts
    #    for and M6 cannot resolve a run to its agent (oaf-api#52).
    refused = await _error(
        harness.service.update_agent_draft(
            plain, agent, before, AgentDraftChange(tools=[AgentToolChoice(tool_id="oaf.lookup")])
        )
    )
    assert refused is not None and refused.code == "auth.forbidden"

    # 2. The assistant may not set either flag, in any position of the list.
    for tools in (
        [AgentToolChoice(tool_id="oaf.lookup", approval_off=True)],
        [AgentToolChoice(tool_id="oaf.lookup", safe_after_untrusted=True)],
        [
            AgentToolChoice(tool_id="oaf.lookup"),
            AgentToolChoice(tool_id="oaf.fetch", approval_off=True),
        ],
        [
            AgentToolChoice(tool_id="oaf.lookup"),
            AgentToolChoice(tool_id="oaf.lookup", safe_after_untrusted=True),
        ],
    ):
        refused = await _error(
            harness.service.update_agent_draft(
                assistant, agent, before, AgentDraftChange(tools=tools)
            )
        )
        assert refused is not None, f"accepted a switched-off approval: {tools}"
        assert refused.code == "agent.tool_approval_not_a_runs_to_set", refused.code

    # Nothing was written by any refusal.
    still = await harness.service.get_agent(ctx, agent)
    assert (still.revision, still.tools) == (before, [])
    assert harness.audit_actions("t1").count("agents.tool.approval_change_refused") == 4

    # 3. And the tool itself goes on, at the safe defaults.
    await harness.service.update_agent_draft(
        assistant,
        agent,
        before,
        AgentDraftChange(tools=[AgentToolChoice(tool_id="oaf.lookup")]),
    )
    after = await harness.service.get_agent(ctx, agent)
    assert [t.tool_id for t in after.tools] == ["oaf.lookup"]
    assert after.tools[0].approval_off is False
    assert after.tools[0].safe_after_untrusted is False


async def test_an_assistant_run_sets_allowed_hosts_on_a_draft_and_each_one_is_audited(
    harness: RealAgentsHarness,
) -> None:
    """oaf-box#60, as ruled: the assistant may set a draft's hosts, and every host it adds is
    its own audit entry. A host already on the draft is not "added" again, and a run that is not
    the assistant may not write the list at all."""
    ctx = await harness.context("t1", "session", "builder")
    agent = await _draft(harness, ctx)
    assistant = ctx.model_copy(update={"credential": "run", "source": "assistant"})
    plain = await harness.context("t1", "run")

    revision = (await harness.service.get_agent(ctx, agent)).revision
    refused = await _error(
        harness.service.update_agent_draft(
            plain, agent, revision, AgentDraftChange(allowed_hosts=["feeds.example.org"])
        )
    )
    assert refused is not None and refused.code == "auth.forbidden"
    assert harness.audit_actions("t1").count("agents.allowed_hosts.change_refused") == 1

    await harness.service.update_agent_draft(
        assistant,
        agent,
        revision,
        AgentDraftChange(allowed_hosts=["Feeds.Example.org", "api.example.com"]),
    )
    assert (await harness.service.get_agent(ctx, agent)).allowed_hosts == [
        "feeds.example.org",
        "api.example.com",
    ]
    assert harness.audit_actions("t1").count("agents.allowed_host.added") == 2

    revision = (await harness.service.get_agent(ctx, agent)).revision
    await harness.service.update_agent_draft(
        assistant,
        agent,
        revision,
        AgentDraftChange(allowed_hosts=["feeds.example.org", "news.example.net"]),
    )
    assert harness.audit_actions("t1").count("agents.allowed_host.added") == 3
    entries = harness.su.execute(
        "SELECT after FROM m13_observability.audit_entries WHERE tenant_id = %s "
        "AND action = 'agents.allowed_host.added'",
        (to_uuid(harness.m01.tenant("t1"), "ten"),),
    ).fetchall()
    # Sorted: two entries of one write can share a timestamp.
    assert sorted(e[0]["host"] for e in entries) == [
        "api.example.com",
        "feeds.example.org",
        "news.example.net",
    ]

    # A person's own write is audited as an update, not host by host.
    await _edit(harness, ctx, agent, allowed_hosts=["feeds.example.org", "other.example.com"])
    assert harness.audit_actions("t1").count("agents.allowed_host.added") == 3


class _Ledger:
    """M9's ``getOperation`` as the write boundary reads it (OpenAgenticFramework#597): one
    entry per key, as the gate stored it."""

    def __init__(self) -> None:
        self.entries: dict[str, LedgerEntry] = {}

    def approve(
        self,
        key: str,
        target: str,
        revision: int,
        changes: list[ChangedElement],
        *,
        by: str | None = "session",
        tool: str = "agents.update_draft",
        state: str = "intended",
    ) -> None:
        now = datetime.now(UTC)
        self.entries[key] = LedgerEntry(
            key=key,
            run_id=new_id("run"),
            step_id="s1",
            item_index=0,
            tool=ToolPin(
                package=None,
                package_version=None,
                tool_id=tool,
                schema_version=1,
                identity_digest=None,
            ),
            state=state,  # type: ignore[arg-type]
            fencing=1,
            created_at=now,
            updated_at=now,
            change_risk=ChangeRisk(
                revision=revision,
                changes=changes,
                target=target,
                approved_by_kind=by,  # type: ignore[arg-type]
            ),
        )

    async def get_operation(self, ctx: TenantContext, key: str) -> LedgerEntry:
        if key not in self.entries:
            raise ApiError("run_operation.not_found", status=404)
        return self.entries[key]

    async def consume_approved_action(self, *args: Any) -> None:  # pragma: no cover
        raise AssertionError("not used here")

    async def get_pending_action(self, *args: Any) -> Any:  # pragma: no cover
        raise AssertionError("not used here")


async def test_change_risk_is_enforced_at_the_write(harness: RealAgentsHarness) -> None:
    """M09's write boundary (OpenAgenticFramework#597): once an agent has ever been published, the
    assistant's risky draft write (here its allowed hosts, widened or narrowed) is admitted only
    with the ledger entry a person approved for exactly that write -- this agent, this revision,
    every changed element with its value -- and one approval writes once. A wording change needs
    none, and a person's own edit is never asked."""
    ctx = await harness.context("t1", "session", "builder")
    agent = await _draft(harness, ctx, allowed_hosts=["feeds.example.org", "api.example.com"])
    await _publish(harness, ctx, agent)
    await harness.service.stop_agent(ctx, agent)  # stopped, but it has been published
    await harness.service.acquire_lock(ctx, agent)
    assistant = ctx.model_copy(update={"credential": "run", "source": "assistant"})
    ledger = _Ledger()
    harness.service.use_approvals(ledger)  # type: ignore[arg-type]
    narrowed = {"allowed_hosts": ["feeds.example.org"]}
    element = [ChangedElement(element="allowed_hosts", value=["feeds.example.org"], risky=True)]

    async def write(key: str | None, body: dict[str, Any] = narrowed) -> str | None:
        revision = (await harness.service.get_agent(ctx, agent)).revision
        try:
            await harness.service.update_agent_draft(
                assistant,
                agent,
                revision,
                AgentDraftChange(**body),
                body=body,
                ledger_key=key,
            )
        except ApiError as exc:
            return exc.code
        return None

    revision = (await harness.service.get_agent(ctx, agent)).revision
    needs = "agent.change_needs_approval"
    # No key, an unknown key, and entries that are not this write's approval.
    assert await write(None) == needs
    assert await write("k-missing") == needs
    ledger.approve("k-unapproved", agent, revision, element, by=None)
    assert await write("k-unapproved") == needs
    ledger.approve("k-deadline", agent, revision, element, by="deadline")
    assert await write("k-deadline") == needs
    ledger.approve("k-other-agent", new_id("agt"), revision, element)
    assert await write("k-other-agent") == needs
    ledger.approve("k-old-revision", agent, revision - 1, element)
    assert await write("k-old-revision") == needs
    other_host = [ChangedElement(element="allowed_hosts", value=["evil.example.com"], risky=True)]
    ledger.approve("k-other-value", agent, revision, other_host)
    assert await write("k-other-value") == needs
    ledger.approve("k-done", agent, revision, element, state="succeeded")
    assert await write("k-done") == needs
    ledger.approve("k-wrong-tool", agent, revision, element, tool="workflows.add_node")
    assert await write("k-wrong-tool") == needs
    still = await harness.service.get_agent(ctx, agent)
    assert (still.revision, still.allowed_hosts) == (
        revision,
        ["feeds.example.org", "api.example.com"],
    )

    # The approval of exactly this write admits it, once.
    ledger.approve("k-approved", agent, revision, element)
    assert await write("k-approved") is None
    assert (await harness.service.get_agent(ctx, agent)).allowed_hosts == ["feeds.example.org"]
    # One approval writes once: with the hosts put back by a person, the same key at the new
    # revision no longer matches what was approved.
    await _edit(harness, ctx, agent, allowed_hosts=["feeds.example.org", "api.example.com"])
    assert await write("k-approved") == needs

    # Wording asks nothing; a person widens by hand with no approval at all.
    assert await write(None, {"prompt": "Reworded"}) is None
    await _edit(harness, ctx, agent, allowed_hosts=["evil.example.com"])
    assert (await harness.service.get_agent(ctx, agent)).allowed_hosts == ["evil.example.com"]


async def test_an_assistant_run_sets_an_output_schema_and_examples_on_a_draft(
    harness: RealAgentsHarness,
) -> None:
    """oaf-box#60: ``output_schema`` and ``examples`` carry no access risk, so the assistant's
    run sets them like any other draft field."""
    ctx = await harness.context("t1", "session", "builder")
    agent = await _draft(harness, ctx)
    assistant = ctx.model_copy(update={"credential": "run", "source": "assistant"})
    schema = {
        "type": "object",
        "properties": {"email": {"type": "string"}},
        "required": ["email"],
    }
    revision = (await harness.service.get_agent(ctx, agent)).revision
    await harness.service.update_agent_draft(
        assistant,
        agent,
        revision,
        AgentDraftChange(
            output_schema=schema,
            examples=[
                DraftExample(input="Ana, ana@acme.example", output='{"email": "ana@acme.example"}')
            ],
        ),
    )
    after = await harness.service.get_agent(ctx, agent)
    assert after.output_schema == schema
    assert [(e.input, e.output) for e in after.examples] == [
        ("Ana, ana@acme.example", '{"email": "ana@acme.example"}')
    ]
