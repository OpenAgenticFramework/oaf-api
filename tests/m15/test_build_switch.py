# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A first build and its per-build switch, where the kernel suite does not reach
(OpenAgenticFramework#591; contract M15 section 3 *A first build, and building without asking*).

The kernel suite holds the switch's rules and the waiver's shape over this service. What it cannot
see: "never published" answered by M6's real versions, so a published and then stopped agent is
still published; the definition M9 reads over the real listener carrying the waiver; and the
table's own check, whoever writes the row.
"""

from collections.abc import AsyncIterator
from typing import Any

import psycopg
import pytest
from oaf_kernel.contracts.m15_assistant import (
    AssistantInternalV1,
    ConversationSettingsIn,
    GetAssistantDefinitionRequest,
)
from oaf_kernel.db import bind_credential
from oaf_kernel.ids import to_uuid

from oaf_api.m01_identity.directory import PostgresDirectory
from oaf_api.m15_assistant import internal as m15_internal
from tests.m15.harness import RealAssistantHarness
from tests.runner_listener import RunnerListener

pytestmark = pytest.mark.asyncio


@pytest.fixture
async def listener(harness: RealAssistantHarness) -> AsyncIterator[RunnerListener]:
    served = RunnerListener(harness.engine, harness.database)
    m15_internal.mount(
        served.app.state.internal,
        engine=harness.engine,
        authorizer=harness.m01.authorizer,
        roles=PostgresDirectory(harness.engine),
        targets=harness.targets,
    )
    try:
        yield served
    finally:
        await served.close()


async def _definition(harness: RealAssistantHarness, listener: RunnerListener, conv: object) -> Any:
    run = await harness.run_context_of(conv.id)  # type: ignore[attr-defined]
    orchestrator: AssistantInternalV1 = listener.client(AssistantInternalV1, "orchestrator")
    with bind_credential(run):
        got = await orchestrator.get_assistant_definition(
            GetAssistantDefinitionRequest(run_id=conv.run_id)  # type: ignore[attr-defined]
        )
    return got.definition


async def _waiver(harness: RealAssistantHarness, listener: RunnerListener, conv: object) -> object:
    return (await _definition(harness, listener, conv)).build_waiver


async def test_m9_reads_the_waiver_and_a_stopped_agent_is_still_published(
    harness: RealAssistantHarness, listener: RunnerListener
) -> None:
    await harness.install_assistant_package("1.0.0")
    ana = await harness.person("usr_ana", "t1")
    conv = await harness.assistant.start_conversation(ana, "build_agent", None)
    run = await harness.run_context_of(conv.id)
    made = await harness.forward_call(conv.id, "createAgent")
    await harness.assistant.record_change(run, conv.id, made)
    waiver = await _waiver(harness, listener, conv)
    assert waiver is not None
    assert waiver.created == [made.target_id] and waiver.unpublished == [made.target_id]
    assert waiver.owner == ana.actor.id and waiver.without_asking_at is None
    await harness.publish_by_person("usr_ana", made.target_id)
    with_version = await _waiver(harness, listener, conv)
    assert with_version is not None and with_version.unpublished == []
    # Stopped: no live version, and still not a first-build target -- it has been published.
    await harness.service.stop_agent(ana, made.target_id)
    stopped = await _waiver(harness, listener, conv)
    assert stopped is not None
    assert stopped.created == [made.target_id] and stopped.unpublished == []
    # The switch reaches M9 at its next read.
    await harness.assistant.update_conversation_settings(
        ana, conv.id, ConversationSettingsIn(build_without_asking=True)
    )
    switched = await _waiver(harness, listener, conv)
    assert switched is not None and switched.without_asking_at is not None


async def test_a_change_conversation_gives_m9_no_build_waiver_and_its_switch_a_change_waiver(
    harness: RealAssistantHarness, listener: RunnerListener
) -> None:
    """OpenAgenticFramework#634: over the real listener, a change conversation carries no
    ``build_waiver`` ever, and a ``change_waiver`` naming its target only while its switch is on
    and its user may publish the target (M1's own sharing, read at that call)."""
    await harness.install_assistant_package("1.0.0")
    ana = await harness.person("usr_ana", "t1")
    agent = (await harness.service.create_agent(ana, "Made by hand", None)).id
    conv = await harness.assistant.start_conversation(ana, "change_agent", agent)
    off = await _definition(harness, listener, conv)
    assert off.build_waiver is None and off.change_waiver is None
    await harness.assistant.update_conversation_settings(
        ana, conv.id, ConversationSettingsIn(build_without_asking=True)
    )
    on = await _definition(harness, listener, conv)
    assert on.build_waiver is None and on.change_waiver is not None
    waiver = on.change_waiver
    assert (waiver.owner, waiver.target_kind, waiver.target_id) == (ana.actor.id, "agent", agent)
    await harness.assistant.update_conversation_settings(
        ana, conv.id, ConversationSettingsIn(build_without_asking=False)
    )
    assert (await _definition(harness, listener, conv)).change_waiver is None


async def test_the_table_refuses_the_switch_outside_a_build_or_change_mode(
    harness: RealAssistantHarness,
) -> None:
    await harness.install_assistant_package("1.0.0")
    ana = await harness.person("usr_ana", "t1")
    agent = (await harness.service.create_agent(ana, "Made by hand", None)).id
    changing = await harness.assistant.start_conversation(ana, "change_agent", agent)
    harness.su.commit()
    # A change conversation admits it since OpenAgenticFramework#634 (the control).
    harness.su.execute(
        "UPDATE m15_assistant.conversations SET build_without_asking_at = now() WHERE id = %s",
        (to_uuid(changing.id, "asc"),),
    )
    harness.su.commit()
    conv = await harness.assistant.start_conversation(ana, "explain", agent)
    harness.su.commit()
    with pytest.raises(psycopg.errors.CheckViolation):
        harness.su.execute(
            "UPDATE m15_assistant.conversations SET build_without_asking_at = now() WHERE id = %s",
            (to_uuid(conv.id, "asc"),),
        )
    harness.su.rollback()
