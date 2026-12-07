# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The input an agent declares (OpenAgenticFramework#593; contract M06 *Amendments (2026-11-27,
OpenAgenticFramework#593)* point 1).

A draft may carry an ``input_schema``, checked with the kernel's ``input_schema_problem`` at the
write and again when publish or a test snapshot freezes it. It is off until the installation turns
it on (``Settings.agent_input_schema``): every reader of a frozen version must be on the kernel
that has the field first, so until then a non-null value is ``agent.setting_unsupported``.
"""

from typing import Any

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m06_agents import AgentEngineSettings
from oaf_kernel.errors import ApiError

from oaf_api.m06_agents.service import INPUT_SCHEMA_FLAG, INSTALLATION_SETTING_OFF
from oaf_api.m06_agents.types import AgentDraftChange, AgentModelChoice, EngineChoice
from oaf_api.settings import Settings
from tests.m06.harness import MINIMAL, STUB_PROVIDER, STUB_TOOLS_MODEL, RealAgentsHarness

SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {"topic": {"type": "string", "title": "Topic"}},
    "required": ["topic"],
}


OFF = {
    "setting": "input_schema",
    "reason": INSTALLATION_SETTING_OFF,
    "flag": INPUT_SCHEMA_FLAG,
}


def _on(harness: RealAgentsHarness) -> RealAgentsHarness:
    """The installation with ``OAF_AGENT_INPUT_SCHEMA=true``, as ``create_app`` passes it."""
    harness.service._input_schemas = True
    return harness


async def _draft(harness: RealAgentsHarness, ctx: TenantContext) -> tuple[str, int]:
    agent = await harness.service.create_agent(ctx, "Feed", None)
    agent = await harness.service.update_agent_draft(
        ctx,
        agent.id,
        agent.revision,
        AgentDraftChange(
            prompt="Summarise today's feed.",
            model=AgentModelChoice(provider_id=STUB_PROVIDER, model_name=STUB_TOOLS_MODEL),
            engine=EngineChoice(engine_id=MINIMAL.engine_id, version=MINIMAL.version),
        ),
    )
    return agent.id, agent.revision


async def _refusal(harness: RealAgentsHarness, schema: Any) -> ApiError:
    ctx = await harness.context("t1", "session", "owner")
    agent_id, revision = await _draft(harness, ctx)
    with pytest.raises(ApiError) as caught:
        await harness.service.update_agent_draft(
            ctx, agent_id, revision, AgentDraftChange(input_schema=schema)
        )
    after = await harness.service.get_agent(ctx, agent_id)
    assert (after.input_schema, after.revision) == (None, revision), "a refusal wrote nothing"
    return caught.value


def test_the_setting_is_off_by_default() -> None:
    assert Settings().agent_input_schema is False


async def test_an_input_schema_is_unsupported_until_the_installation_turns_it_on(
    harness: RealAgentsHarness,
) -> None:
    error = await _refusal(harness, SCHEMA)
    assert (error.code, error.status, error.details) == ("agent.setting_unsupported", 400, OFF)
    # Clearing it needs nothing turned on: an agent with none is the default.
    ctx = await harness.context("t1", "session", "owner")
    agent_id, revision = await _draft(harness, ctx)
    cleared = await harness.service.update_agent_draft(
        ctx, agent_id, revision, AgentDraftChange(input_schema=None)
    )
    assert cleared.input_schema is None


async def test_an_input_schema_whose_top_level_is_not_an_object_is_refused(
    harness: RealAgentsHarness,
) -> None:
    error = await _refusal(_on(harness), {"type": "array", "items": {"type": "string"}})
    assert (error.code, error.status, error.details) == (
        "request.validation",
        400,
        {"field": "input_schema", "reason": "not_an_object_schema"},
    )


async def test_an_input_schema_with_a_non_local_ref_is_refused(
    harness: RealAgentsHarness,
) -> None:
    schema = {"type": "object", "properties": {"x": {"$ref": "https://example.test/s.json"}}}
    error = await _refusal(_on(harness), schema)
    assert error.details == {"field": "input_schema", "reason": "non_local_reference"}


async def test_an_input_schema_naming_another_dialect_is_refused(
    harness: RealAgentsHarness,
) -> None:
    schema = {"type": "object", "$schema": "http://json-schema.org/draft-07/schema#"}
    error = await _refusal(_on(harness), schema)
    assert error.details == {"field": "input_schema", "reason": "unsupported_dialect"}


async def test_a_declared_input_is_stored_frozen_and_snapshotted(
    harness: RealAgentsHarness,
) -> None:
    _on(harness)
    ctx = await harness.context("t1", "session", "owner")
    agent_id, revision = await _draft(harness, ctx)
    agent = await harness.service.update_agent_draft(
        ctx, agent_id, revision, AgentDraftChange(input_schema=SCHEMA)
    )
    assert agent.input_schema == SCHEMA
    snapshot = await harness.service.freeze_draft_for_test(ctx, agent_id)
    assert (await harness.service.get_test_snapshot(ctx, snapshot)).input_schema == SCHEMA
    version = await harness.service.publish_agent(ctx, agent_id, agent.revision)
    assert version.definition.input_schema == SCHEMA
    copied = await harness.service.copy_agent(ctx, agent_id, None)
    assert copied.input_schema == SCHEMA


async def test_a_version_without_an_input_schema_is_frozen_without_the_field(
    harness: RealAgentsHarness,
) -> None:
    """Point 1's compatibility rule, end to end: a version with no declared input is stored and
    served without the key, so a reader on the kernel from before it reads it unchanged."""
    ctx = await harness.context("t1", "session", "owner")
    agent_id, revision = await _draft(harness, ctx)
    version = await harness.service.publish_agent(ctx, agent_id, revision)
    assert version.definition.input_schema is None
    assert "input_schema" not in version.definition.model_dump(mode="json")


async def test_a_stored_input_schema_is_not_frozen_while_the_setting_is_off(
    harness: RealAgentsHarness,
) -> None:
    """The rollout gate holds at freeze too: a schema saved while the setting was on is refused
    by publish and by a test snapshot once it is turned off (a rollback), so no version carries
    the field for a reader that cannot read it."""
    _on(harness)
    ctx = await harness.context("t1", "session", "owner")
    agent_id, revision = await _draft(harness, ctx)
    agent = await harness.service.update_agent_draft(
        ctx, agent_id, revision, AgentDraftChange(input_schema=SCHEMA)
    )
    harness.service._input_schemas = False
    for attempt in (
        harness.service.freeze_draft_for_test(ctx, agent_id),
        harness.service.publish_agent(ctx, agent_id, agent.revision),
    ):
        with pytest.raises(ApiError) as caught:
            await attempt
        assert (caught.value.code, caught.value.details) == ("agent.setting_unsupported", OFF)


# ------------------------------------------------- telling the three causes apart (oaf-api#704)


async def _relayed_engine_refusal(harness: RealAgentsHarness) -> ApiError:
    """The ``engine.setting_unsupported`` M7 raises, relayed as the agent's refusal at publish.

    The second of the three causes that answer ``agent.setting_unsupported``: ``invented`` is not
    in ``minimal@1.0.0``'s ``supported_settings``, so this is an engine that genuinely cannot do
    what the draft asks, and the builder's action is to change the agent.
    """
    ctx = await harness.context("t1", "session", "owner")
    agent_id, revision = await _draft(harness, ctx)
    agent = await harness.service.update_agent_draft(
        ctx,
        agent_id,
        revision,
        AgentDraftChange(engine_settings=AgentEngineSettings(invented=True)),
    )
    with pytest.raises(ApiError) as caught:
        await harness.service.publish_agent(ctx, agent_id, agent.revision)
    assert caught.value.code == "agent.setting_unsupported", "the relayed refusal, not another"
    return caught.value


def test_the_named_flag_is_the_installations_own_setting() -> None:
    """``details.flag`` is an environment variable an operator can actually set: the one
    ``Settings.agent_input_schema`` reads, under the settings' own prefix. Pinned here so a
    rename of the setting cannot leave the refusal naming a variable that does nothing."""
    prefix = Settings.model_config["env_prefix"]
    assert "agent_input_schema" in Settings.model_fields
    assert INPUT_SCHEMA_FLAG == f"{prefix}agent_input_schema".upper()


async def test_the_flag_off_refusal_does_not_name_the_engine(
    harness: RealAgentsHarness,
) -> None:
    """oaf-api#704 point 2. The engine is not the cause and has nothing to do with the fix, so
    nothing in the answer points at it -- not a key, not the engine id, not its version. The
    refusal that *is* about the engine names it, which is what makes this assertion mean
    something rather than hold over an empty answer.
    """
    off = await _refusal(harness, SCHEMA)
    assert off.details == OFF
    for part in off.details.keys() | {str(v) for v in off.details.values()}:
        assert "engine" not in part.lower(), part
        assert MINIMAL.engine_id not in part and MINIMAL.version not in part, part
    relayed = await _relayed_engine_refusal(harness)
    assert relayed.details["engine"] == MINIMAL.engine_id, "the engine's refusal names it"


async def test_the_flag_off_refusal_differs_from_the_engines_own(
    harness: RealAgentsHarness,
) -> None:
    """oaf-api#704 point 1. Both are ``agent.setting_unsupported`` 400 -- the same code, as the
    contract says -- and the two ``details`` are not equal, so a caller has a next action for
    each: set the variable, or change the agent. ``reason`` is the discriminator: the flag-off
    refusal carries one and the engine's does not.
    """
    off = await _refusal(harness, SCHEMA)
    relayed = await _relayed_engine_refusal(harness)
    assert off.code == relayed.code == "agent.setting_unsupported"
    assert off.status == relayed.status == 400
    assert off.details != relayed.details
    assert off.details["reason"] == INSTALLATION_SETTING_OFF
    assert "reason" not in relayed.details


async def test_turning_the_flag_on_leaves_the_refusal_path_alone(
    harness: RealAgentsHarness,
) -> None:
    """oaf-api#704 point 4, as one assertion rather than only as the tests above it: with the
    setting on, ``updateAgentDraft`` with a good schema is not refused at all, and a bad one is
    still ``request.validation`` on the field -- never the installation's refusal."""
    _on(harness)
    ctx = await harness.context("t1", "session", "owner")
    agent_id, revision = await _draft(harness, ctx)
    agent = await harness.service.update_agent_draft(
        ctx, agent_id, revision, AgentDraftChange(input_schema=SCHEMA)
    )
    assert agent.input_schema == SCHEMA
    bad = await _refusal(_on(harness), {"type": "array"})
    assert bad.code == "request.validation"
    assert "reason" in bad.details and bad.details["reason"] != INSTALLATION_SETTING_OFF
    assert "flag" not in bad.details
