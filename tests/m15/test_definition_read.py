# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M15's ``get_assistant_definition`` over the real listener (oaf-orchestrator#6 item 2; glue#377).

What the kernel suite does not reach: the call as oaf-orchestrator makes it (service
``orchestrator``, the claimed run's own credential, through ``build_internal_app`` behind the real
M1 resolver and the production ``mount``), the model the start handed M9 being the one the
definition answers (R22), a conversation with no recorded model, and the read waiting for a
conversation that is not yet linked to its run.
"""

import asyncio
import json
import uuid
from collections.abc import AsyncIterator

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m04_providers import ModelRef
from oaf_kernel.contracts.m15_assistant import (
    ASSISTANT_TOOLS,
    AssistantDefinition,
    AssistantInternalV1,
    GetAssistantDefinitionRequest,
    OnboardingProfileIn,
)
from oaf_kernel.db import bind_credential
from oaf_kernel.definitions import ToolPin
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, to_uuid

from oaf_api.m15_assistant import internal as m15_internal
from oaf_api.m15_assistant.definition import (
    DEFINITION_VERSION,
    LIMITS,
    interface_language_line,
    model_list_prompt,
    prompt,
    tool_lines,
)
from oaf_api.m15_assistant.service import read_definition
from tests.m05.platform_packages import assistant_manifest, signed_mount
from tests.m15.harness import RealAssistantHarness
from tests.runner_listener import RunnerListener

pytestmark = pytest.mark.asyncio


@pytest.fixture
async def listener(harness: RealAssistantHarness) -> AsyncIterator[RunnerListener]:
    served = RunnerListener(harness.engine, harness.database)
    m15_internal.mount(
        served.app.state.internal, engine=harness.engine, authorizer=harness.m01.authorizer
    )
    try:
        yield served
    finally:
        await served.close()


async def _code(call: object) -> str:
    try:
        await call  # type: ignore[misc]
    except ApiError as refused:
        return refused.code
    raise AssertionError("the call was not refused")


async def test_the_orchestrator_reads_its_runs_definition_with_the_model_it_started_on(
    harness: RealAssistantHarness, listener: RunnerListener
) -> None:
    digest = await harness.install_assistant_package("1.0.0")
    ana = await harness.person("usr_ana", "t1")
    started_on = harness.providers.ready_model
    conv = await harness.assistant.start_conversation(ana, "build_agent", None)
    # One read of the status at the start: the model M9 was handed for the run's scope is the
    # one the row keeps.
    assert harness.runs.models[conv.id] == started_on
    run = await harness.run_context_of(conv.id)
    orchestrator: AssistantInternalV1 = listener.client(AssistantInternalV1, "orchestrator")
    with bind_credential(run):
        got = (
            await orchestrator.get_assistant_definition(
                GetAssistantDefinitionRequest(run_id=conv.run_id)
            )
        ).definition
    assert got.provider_ref == started_on
    assert got.memory_binding.conversation_id == conv.id
    assert got.platform_tools == dict(ASSISTANT_TOOLS)
    assert got.package_pin == ("oaf/assistant", "1.0.0", digest)
    assert got.limits.max_steps == LIMITS.max_steps
    assert got.limits.max_run_time_s == LIMITS.max_run_time_s
    # R22: the tenant's default moves, the running conversation's definition does not.
    moved = await harness.change_default_model()
    with bind_credential(run):
        again = (
            await orchestrator.get_assistant_definition(
                GetAssistantDefinitionRequest(run_id=conv.run_id)
            )
        ).definition
    assert again.provider_ref == started_on != moved


@pytest.mark.parametrize("tool", ["apis.request_add", "agents.get"])
async def test_a_run_pinned_before_a_tool_was_added_still_claims(
    harness: RealAssistantHarness, listener: RunnerListener, tool: str
) -> None:
    """OpenAgenticFramework#653, over the real listener: the pins of a conversation started on an
    earlier release, which had one tool fewer."""
    await harness.install_assistant_package("1.0.0")
    ana = await harness.person("usr_ana", "t1")
    conv = await harness.assistant.start_conversation(ana, "build_agent", None)
    run = await harness.run_context_of(conv.id)
    orchestrator: AssistantInternalV1 = listener.client(AssistantInternalV1, "orchestrator")
    request = GetAssistantDefinitionRequest(run_id=conv.run_id)

    async def read() -> AssistantDefinition:
        with bind_credential(run):
            return (await orchestrator.get_assistant_definition(request)).definition

    async def pins(value: list[ToolPin]) -> None:
        harness.su.execute(
            "UPDATE m15_assistant.conversations SET tool_pins = %s::jsonb WHERE id = %s",
            (json.dumps([p.model_dump(mode="json") for p in value]), to_uuid(conv.id, "asc")),
        )

    first = await read()
    assert tool in first.platform_tools
    before = [p for p in first.tool_pins if p.tool_id != tool]
    await pins(before)
    again = await read()
    assert again.tool_pins == before
    assert set(first.platform_tools) - set(again.platform_tools) == {
        t for t in ASSISTANT_TOOLS if t == tool or t.startswith(tool + ".")
    }
    # The other way round: a pin of a tool this release does not have.
    await pins([*first.tool_pins, first.tool_pins[0].model_copy(update={"tool_id": "gone"})])
    assert await _code(read()) == "assistant.conversation_closed"
    # Nothing was written by the refusal: the pins it had are served as before.
    await pins(list(first.tool_pins))
    assert await read() == first


async def test_only_the_orchestrator_with_the_runs_own_credential(
    harness: RealAssistantHarness, listener: RunnerListener
) -> None:
    ana = await harness.person("usr_ana", "t1")
    conv = await harness.assistant.start_conversation(ana, "build_agent", None)
    other = await harness.assistant.start_conversation(ana, "build_agent", None)
    run = await harness.run_context_of(conv.id)
    request = GetAssistantDefinitionRequest(run_id=conv.run_id)
    runner: AssistantInternalV1 = listener.client(AssistantInternalV1, "runner")
    with bind_credential(run):
        assert await _code(runner.get_assistant_definition(request)) == "auth.forbidden"
    orchestrator: AssistantInternalV1 = listener.client(AssistantInternalV1, "orchestrator")
    with bind_credential(await harness.run_context_of(other.id)):
        assert await _code(orchestrator.get_assistant_definition(request)) == "auth.forbidden"
    with bind_credential(ana):
        assert await _code(orchestrator.get_assistant_definition(request)) == (
            "auth.credential_kind_not_accepted"
        )
    agent_run = await harness.non_assistant_run()
    with bind_credential(agent_run):
        own = GetAssistantDefinitionRequest(run_id=agent_run.actor.id)
        assert await _code(orchestrator.get_assistant_definition(own)) == (
            "assistant.not_assistant_run"
        )


async def test_a_conversation_with_no_recorded_model_has_no_definition(
    harness: RealAssistantHarness,
) -> None:
    """A conversation from before the model was kept: its run was refused at every claim, and
    the read answers a refusal rather than a model read from M4 now."""
    ana = await harness.person("usr_ana", "t1")
    conv = await harness.assistant.start_conversation(ana, "build_agent", None)
    harness.su.execute(
        "UPDATE m15_assistant.conversations SET provider_id = NULL, model_name = NULL "
        "WHERE id = %s",
        (to_uuid(conv.id, "asc"),),
    )
    run = await harness.run_context_of(conv.id)
    read = read_definition(harness.engine, harness.m01.authorizer, run, conv.run_id)
    assert await _code(read) == "auth.forbidden"


async def test_the_model_columns_are_set_together(harness: RealAssistantHarness) -> None:
    ana = await harness.person("usr_ana", "t1")
    conv = await harness.assistant.start_conversation(ana, "build_agent", None)
    with pytest.raises(Exception, match="conversations_model_pair"):
        harness.su.execute(
            "UPDATE m15_assistant.conversations SET model_name = NULL WHERE id = %s",
            (to_uuid(conv.id, "asc"),),
        )


async def _unlinked_assistant_run(
    harness: RealAssistantHarness,
) -> tuple[str, uuid.UUID, TenantContext]:
    """An assistant run M9 started and a worker claimed before ``start_conversation`` wrote its
    id on the conversation row: its scope and credential exist, no row names it yet."""
    ana = await harness.person("usr_ana", "t1")
    run = uuid.uuid4()
    harness.su.execute(
        "INSERT INTO m01_identity.run_scopes (tenant_id, run_id, version_ref, started_by, "
        "on_behalf_of_user_id) VALUES (%s, %s, %s, %s, %s)",
        (
            to_uuid(ana.tenant_id, "ten"),
            run,
            f"assistant:assistant:{DEFINITION_VERSION}",
            ana.actor.id,
            ana.actor.id,
        ),
    )
    value = harness.m01._seed("run", ana.tenant_id, run)
    row = uuid.uuid4()
    harness.su.execute(
        "INSERT INTO m15_assistant.conversations (tenant_id, id, user_id, mode, provider_id, "
        "model_name) VALUES (%s, %s, %s, 'build_agent', %s, %s)",
        (
            to_uuid(ana.tenant_id, "ten"),
            row,
            ana.actor.id,
            harness.providers.ready_model.provider_id,
            harness.providers.ready_model.model_name,
        ),
    )
    return from_uuid(run, "run"), row, await harness.m01.resolve_bearer(value)


async def test_the_read_waits_for_the_conversation_to_name_its_run(
    harness: RealAssistantHarness,
) -> None:
    await harness.install_assistant_package("1.0.0")
    run_id, row, run = await _unlinked_assistant_run(harness)

    async def link() -> None:
        await asyncio.sleep(0.5)
        harness.su.execute(
            "UPDATE m15_assistant.conversations SET run_id = %s WHERE id = %s", (run_id, row)
        )

    linking = asyncio.create_task(link())
    got = await read_definition(
        harness.engine,
        harness.m01.authorizer,
        run,
        run_id,
        link_wait_s=5.0,
    )
    await linking
    assert got.memory_binding.conversation_id == from_uuid(row, "asc")
    assert got.provider_ref == ModelRef.model_validate(harness.providers.ready_model.model_dump())


async def test_the_wait_is_bounded(harness: RealAssistantHarness) -> None:
    run_id, _, run = await _unlinked_assistant_run(harness)
    loop = asyncio.get_running_loop()
    began = loop.time()
    read = read_definition(
        harness.engine,
        harness.m01.authorizer,
        run,
        run_id,
        link_wait_s=0.4,
    )
    assert await _code(read) == "auth.forbidden"
    assert loop.time() - began < 3.0


# --- the run's oaf/assistant copy (oaf-api#556) --------------------------------------------------


async def test_the_pins_are_written_once_on_the_conversation(
    harness: RealAssistantHarness,
) -> None:
    """The first definition writes the pins to the row; a newer copy, and a second read, leave
    them as they were, and what is answered is what the row holds."""
    first = await harness.install_assistant_package("1.0.0")
    ana = await harness.person("usr_ana", "t1")
    conv = await harness.assistant.start_conversation(ana, "build_agent", None)
    key = to_uuid(conv.id, "asc")

    def stored() -> object:
        row = harness.su.execute(
            "SELECT tool_pins FROM m15_assistant.conversations WHERE id = %s", (key,)
        ).fetchone()
        assert row is not None
        return row[0]

    assert stored() is None  # nothing is fixed before the run is defined
    run = await harness.run_context_of(conv.id)
    got = await read_definition(harness.engine, harness.m01.authorizer, run, conv.run_id)
    assert [pin.model_dump(mode="json") for pin in got.tool_pins] == stored()
    await harness.install_assistant_package("2.0.0")
    again = await read_definition(harness.engine, harness.m01.authorizer, run, conv.run_id)
    assert again.tool_pins == got.tool_pins
    assert {pin.identity_digest for pin in again.tool_pins} == {first}


async def test_a_copy_lacking_a_package_tool_is_unavailable_and_fixes_nothing(
    harness: RealAssistantHarness,
) -> None:
    """A stored copy whose manifest does not declare one of the definition's package tools
    cannot carry the run's tools: ``platform.unavailable``, and the row keeps no pins."""
    harness_platform = await _install_lacking(harness, "1.0.0", "agents.list")
    ana = await harness.person("usr_ana", "t1")
    conv = await harness.assistant.start_conversation(ana, "build_agent", None)
    run = await harness.run_context_of(conv.id)
    read = read_definition(harness.engine, harness.m01.authorizer, run, conv.run_id)
    assert await _code(read) == "platform.unavailable"
    row = harness.su.execute(
        "SELECT tool_pins FROM m15_assistant.conversations WHERE id = %s",
        (to_uuid(conv.id, "asc"),),
    ).fetchone()
    assert row == (None,)
    # The control: a complete newer copy, and the same run is pinned to it.
    digest = await harness.install_assistant_package("1.1.0")
    got = await read_definition(harness.engine, harness.m01.authorizer, run, conv.run_id)
    assert got.package_pin == ("oaf/assistant", "1.1.0", digest) != harness_platform


async def _install_lacking(harness: RealAssistantHarness, version: str, tool: str) -> str:
    """A signed ``oaf/assistant`` whose manifest leaves ``tool`` out, through the real install."""
    await harness.install_assistant_package("0.0.1")  # makes the installer; complete, but older
    assert harness._platform is not None
    digest = signed_mount(harness._platform.mounts, assistant_manifest(version, leave_out=tool))
    await harness._platform.run()
    return digest


async def test_assistant_definition_of_a_completed_onboarding_is_closed(
    harness: RealAssistantHarness, listener: RunnerListener
) -> None:
    """oaf-orchestrator#147: an onboarding run never ended after the wizard and held a worker. Once
    the profile is completed, the definition read of that onboarding conversation's run answers
    ``assistant.conversation_closed`` (M9 asks at idle and ends the run). Before it, and for any
    other mode, the definition is served -- with the short idle pause on the wire."""
    await harness.install_assistant_package("1.0.0")
    ana = await harness.person("usr_ana", "t1")
    onboarding = await harness.assistant.start_conversation(ana, "onboarding", None)
    building = await harness.assistant.start_conversation(ana, "build_agent", None)
    orchestrator: AssistantInternalV1 = listener.client(AssistantInternalV1, "orchestrator")
    run = await harness.run_context_of(onboarding.id)
    request = GetAssistantDefinitionRequest(run_id=onboarding.run_id)
    with bind_credential(run):
        served = (await orchestrator.get_assistant_definition(request)).definition
    assert served.limits.idle_pause_s == LIMITS.idle_pause_s == 90
    # A question asked counts, and does not complete the wizard: still served.
    await harness.assistant.save_profile(run, OnboardingProfileIn(question_asked=True))
    with bind_credential(run):
        await orchestrator.get_assistant_definition(request)
    await harness.assistant.save_profile(run, OnboardingProfileIn(goals="answer support mail"))
    with bind_credential(run):
        assert await _code(orchestrator.get_assistant_definition(request)) == (
            "assistant.conversation_closed"
        )
    # And no message reaches the run while M9 ends it, though the row is still open.
    assert (await harness.assistant.get_conversation(ana, onboarding.id)).state == "open"
    assert await _code(harness.assistant.send_message(ana, onboarding.id, "one more")) == (
        "assistant.conversation_closed"
    )
    # The builder conversation of the same person is not an onboarding one: served.
    builder = await harness.run_context_of(building.id)
    with bind_credential(builder):
        await orchestrator.get_assistant_definition(
            GetAssistantDefinitionRequest(run_id=building.run_id)
        )


async def test_an_onboarding_started_after_completion_is_served(
    harness: RealAssistantHarness,
) -> None:
    """A profile completed before the conversation started (and not saved since) does not end
    the new conversation at its first claim."""
    await harness.install_assistant_package("1.0.0")
    ana = await harness.person("usr_ana", "t1")
    first = await harness.assistant.start_conversation(ana, "onboarding", None)
    await harness.assistant.save_profile(
        await harness.run_context_of(first.id), OnboardingProfileIn(skipped=True)
    )
    again = await harness.assistant.start_conversation(ana, "onboarding", None)
    run = await harness.run_context_of(again.id)
    served = await read_definition(harness.engine, harness.m01.authorizer, run, again.run_id)
    assert served.memory_binding.conversation_id == again.id
    # A question of its own moves ``updated_at`` but completes nothing: still served.
    await harness.assistant.save_profile(run, OnboardingProfileIn(question_asked=True))
    await read_definition(harness.engine, harness.m01.authorizer, run, again.run_id)
    await harness.assistant.send_message(ana, again.id, "hello")
    # Saved again from the new conversation: that one ends too.
    await harness.assistant.save_profile(run, OnboardingProfileIn(goals="triage"))
    read = read_definition(harness.engine, harness.m01.authorizer, run, again.run_id)
    assert await _code(read) == "assistant.conversation_closed"


@pytest.mark.parametrize(("language", "other"), [("en", "es"), ("es", "en")])
async def test_the_definition_serves_only_the_persons_language_and_names_it(
    harness: RealAssistantHarness, language: str, other: str
) -> None:
    """OpenAgenticFramework#611: an English install's onboarding assistant opened in Spanish. The
    run is served the prompt of its person's interface language (M1's ``users.language``) and
    nothing of the other one, ending with the line that names that language, so the first reply
    uses it before the person has written anything. Asserted on the system prompt the run is
    handed, never on a model's answer."""
    await harness.install_assistant_package("1.0.0")
    ana = await harness.person("usr_ana", "t1")
    harness.su.execute(
        "UPDATE m01_identity.users SET language = %s WHERE email = %s",
        (language, "usr_ana@example.com"),
    )
    conv = await harness.assistant.start_conversation(ana, "onboarding", None)
    run = await harness.run_context_of(conv.id)
    got = await harness.assistant.get_assistant_definition(run, conv.run_id)
    assert got.prompt.startswith(prompt(language).rstrip())  # type: ignore[arg-type]
    assert got.prompt.rstrip().endswith(interface_language_line(language))  # type: ignore[arg-type]
    assert prompt(other).splitlines()[0] not in got.prompt  # type: ignore[arg-type]
    assert interface_language_line(other) not in got.prompt  # type: ignore[arg-type]


async def test_without_a_directory_the_definition_names_no_language(
    harness: RealAssistantHarness,
) -> None:
    """No directory to read the language from: the ``en`` prompt as before, with no line naming a
    language it could not see."""
    await harness.install_assistant_package("1.0.0")
    ana = await harness.person("usr_ana", "t1")
    conv = await harness.assistant.start_conversation(ana, "build_agent", None)
    run = await harness.run_context_of(conv.id)
    got = await read_definition(harness.engine, harness.m01.authorizer, run, conv.run_id)
    # ...and the lines of the tools this run's copy carries (OpenAgenticFramework#657), after the
    # model list's lines, which this run's pins name (OpenAgenticFramework#653).
    assert "providers.list_models" in {pin.tool_id for pin in got.tool_pins}
    assert got.prompt == (
        f"{prompt('en').rstrip()}\n\n{model_list_prompt('en')}" + tool_lines("en", got.tool_pins)
    )
    assert "`workflows.request_triggers`" in tool_lines("en", got.tool_pins)
