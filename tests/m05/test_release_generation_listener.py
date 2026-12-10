# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``ToolsInternalV1``'s release generation reads over the real listener (contract M05
*Amendments (2026-12-09, OpenAgenticFramework#33)* point 5 and *#34* point 1).

Mounted by the production ``mount`` over ``PostgresReleaseGenerations``, called as services
``orchestrator`` and ``runner`` under a real ``run`` credential. The rows are planted as the
superuser; ``oaf-release-record`` writing them is ``test_release_generations.py``'s.
"""

import json
from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from oaf_kernel.contracts.m05_tools import (
    CurrentReleaseGenerationQuery,
    GetReleaseGeneration,
    ToolsInternalV1,
)
from oaf_kernel.db import bind_credential
from oaf_kernel.errors import ApiError

from oaf_api.m05_tools.release_generations import PostgresReleaseGenerations
from tests.dbsupport import Install, admin, clear_release_generations
from tests.m05.runner_harness import RealRunnerBoxStartHarness

pytestmark = pytest.mark.asyncio

OLD = "sha256:" + "a1" * 32
NEW = "sha256:" + "b2" * 32


@pytest.fixture(autouse=True)
def _no_generation_yet(request: pytest.FixtureRequest) -> None:
    """These tests record and read generations themselves, so each database starts with none,
    not with the test databases' ``TEST_GENERATION``."""
    if "fresh_db" in request.fixturenames:
        clear_release_generations(request.getfixturevalue("fresh_db"))


def _engines(image: str) -> dict[str, object]:
    return {"engines": [{"engine_id": "minimal", "version": "0.4.0", "image_digest": image}]}


PACKAGE = {
    "publisher": "oaf",
    "name": "assistant",
    "version": "1.0.0",
    "identity_digest": "sha256:" + "0a" * 32,
}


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


def _plant(fresh_db: str, generation: str, image: str, *, current: bool) -> None:
    with admin(fresh_db) as su:
        su.execute(
            "INSERT INTO m05_tools.installation_release_generations VALUES "
            "(%s, %s::jsonb, %s::jsonb, now(), %s)",
            (generation, json.dumps(_engines(image)), json.dumps([PACKAGE]), current),
        )


async def _code(call: object) -> str:
    try:
        await call  # type: ignore[misc]
    except ApiError as refused:
        return refused.code
    raise AssertionError("the call was not refused")


async def test_both_reads_answer_the_stored_generations(
    harness: RealRunnerBoxStartHarness, fresh_db: str
) -> None:
    # The current row is the older one, so "newest" and "current" disagree.
    _plant(fresh_db, NEW, "sha256:" + "02" * 32, current=True)
    _plant(fresh_db, OLD, "sha256:" + "01" * 32, current=False)
    run = await harness.context("t1", "run")
    orchestrator: ToolsInternalV1 = harness.listener.client(ToolsInternalV1, "orchestrator")
    runner: ToolsInternalV1 = harness.listener.client(ToolsInternalV1, "runner")
    with bind_credential(run):
        current = await orchestrator.current_release_generation(CurrentReleaseGenerationQuery())
        old = await runner.get_release_generation(GetReleaseGeneration(generation=OLD))
        old_again = await orchestrator.get_release_generation(GetReleaseGeneration(generation=OLD))
    assert current.generation == NEW
    assert current.engine_descriptors[0].image_digest == "sha256:" + "02" * 32
    assert [p.model_dump() for p in current.platform_packages] == [PACKAGE]
    # Another stored generation keeps its own image while a different one is current.
    assert old.generation == OLD and old == old_again
    assert old.engine_descriptors[0].image_digest == "sha256:" + "01" * 32


async def test_a_missing_generation_is_internal_and_no_current_has_its_own_code(
    harness: RealRunnerBoxStartHarness,
) -> None:
    run = await harness.context("t1", "run")
    orchestrator: ToolsInternalV1 = harness.listener.client(ToolsInternalV1, "orchestrator")
    with bind_credential(run):
        assert (
            await _code(orchestrator.current_release_generation(CurrentReleaseGenerationQuery()))
            == "release.no_current_generation"
        )
        with pytest.raises(ApiError) as missing:
            await orchestrator.current_release_generation(CurrentReleaseGenerationQuery())
        assert missing.value.status == 404
        assert (
            await _code(orchestrator.get_release_generation(GetReleaseGeneration(generation=OLD)))
            == "platform.internal"
        )


async def test_the_runner_cannot_ask_for_the_current_generation(
    harness: RealRunnerBoxStartHarness, fresh_db: str
) -> None:
    """The runner reads a run's recorded generation only; which one is current is M9's to
    decide at a claim."""
    _plant(fresh_db, NEW, "sha256:" + "02" * 32, current=True)
    run = await harness.context("t1", "run")
    runner: ToolsInternalV1 = harness.listener.client(ToolsInternalV1, "runner")
    with bind_credential(run):
        assert (
            await _code(runner.current_release_generation(CurrentReleaseGenerationQuery()))
            == "auth.forbidden"
        )
        assert (
            await runner.get_release_generation(GetReleaseGeneration(generation=NEW))
        ).generation == NEW


async def test_in_process_reads_admit_each_operations_kinds_only(
    harness: RealRunnerBoxStartHarness, fresh_db: str
) -> None:
    """M05 point 5: a stored generation is read by kinds run, session and api_key; a delegation
    or a job is refused before anything is read. The current one is also read under
    ``start_run``'s other two kinds, delegation and job (oaf-kernel 8f3d201)."""
    _plant(fresh_db, NEW, "sha256:" + "02" * 32, current=True)
    reads = PostgresReleaseGenerations(harness.engine)
    for kind in ("run", "session", "api_key"):
        ctx = await harness.context("t1", kind)
        assert (await reads.current_release_generation(ctx)).generation == NEW
        assert (await reads.get_release_generation(ctx, NEW)).generation == NEW
    for kind in ("delegation", "job"):
        ctx = await harness.context("t1", kind)
        assert (await reads.current_release_generation(ctx)).generation == NEW
        assert await _code(reads.get_release_generation(ctx, NEW)) == "auth.forbidden"
