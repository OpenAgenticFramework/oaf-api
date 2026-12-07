# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``ToolsInternalV1.describe_tool`` over the real listener (oaf-engines#30).

M9's approval gate reads a pinned tool's approval settings only for a tool M05 described. Before
this read existed every tool was unknown to the gate, so every write/act call waited for a person
whatever the agent's ``approval_off`` said. Called here as service ``orchestrator`` under a real
``run`` credential, mounted by the production ``mount`` over the real catalogue.
"""

from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from oaf_kernel.contracts.m05_tools import ToolRef, ToolsInternalV1
from oaf_kernel.db import bind_credential
from oaf_kernel.errors import ApiError

from tests.dbsupport import Install
from tests.m05.runner_harness import RealRunnerBoxStartHarness

pytestmark = pytest.mark.asyncio

OPEN_PR = ToolRef(tool_id="git.open_pull_request", schema_version=1)


@pytest.fixture
async def harness(
    install: Install, fresh_db: str, tmp_path: Path
) -> AsyncIterator[RealRunnerBoxStartHarness]:
    h = RealRunnerBoxStartHarness(install, fresh_db, tmp_path / "master-keys", tmp_path / "files")
    await h.start()
    try:
        yield h
    finally:
        await h.close()


async def _code(call: object) -> str:
    try:
        await call  # type: ignore[misc]
    except ApiError as refused:
        return refused.code
    raise AssertionError("the call was not refused")


async def test_orchestrator_reads_a_builtin_descriptor_under_the_run(
    harness: RealRunnerBoxStartHarness,
) -> None:
    run = await harness.context("t1", "run")
    orchestrator: ToolsInternalV1 = harness.listener.client(ToolsInternalV1, "orchestrator")
    with bind_credential(run):
        descriptor = await orchestrator.describe_tool(OPEN_PR)
    expected = await harness.catalogue.describe_tool(run, OPEN_PR)
    assert descriptor == expected
    assert descriptor.effect == "write_act"


async def test_unknown_tool_and_version_are_the_catalogues_codes(
    harness: RealRunnerBoxStartHarness,
) -> None:
    run = await harness.context("t1", "run")
    orchestrator: ToolsInternalV1 = harness.listener.client(ToolsInternalV1, "orchestrator")
    with bind_credential(run):
        missing = ToolRef(tool_id="no.such_tool", schema_version=1)
        assert await _code(orchestrator.describe_tool(missing)) == "tool.not_found"
        later = ToolRef(tool_id=OPEN_PR.tool_id, schema_version=99)
        assert await _code(orchestrator.describe_tool(later)) == "tool.version_not_found"


async def test_only_the_orchestrator_under_a_run_credential(
    harness: RealRunnerBoxStartHarness,
) -> None:
    run = await harness.context("t1", "run")
    runner: ToolsInternalV1 = harness.listener.client(ToolsInternalV1, "runner")
    with bind_credential(run):
        assert await _code(runner.describe_tool(OPEN_PR)) == "auth.forbidden"
    session = await harness.context("t1", "session", "builder")
    orchestrator: ToolsInternalV1 = harness.listener.client(ToolsInternalV1, "orchestrator")
    with bind_credential(session):
        assert await _code(orchestrator.describe_tool(OPEN_PR)) == (
            "auth.credential_kind_not_accepted"
        )
