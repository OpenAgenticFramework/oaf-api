# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``getWorkflow``'s ETag covers ``last_test`` (OpenAgenticFramework#779).

A test run ending changes ``Workflow.last_test`` without moving the draft revision or the lock.
With an ETag of the revision and the lock only, a conditional read after the test answered 304,
and the screen kept the body it read before the test: ``last_test: null``, so the assistant's
publish card said "No passing test of this version yet" and disabled Approve for a draft whose test
had passed, while publish itself would have accepted it.
"""

from collections.abc import AsyncIterator
from typing import Any

import httpx2 as httpx
import pytest
from fastapi import FastAPI
from oaf_kernel.context import TenantContext, current_context
from oaf_kernel.errors import install_error_handler

from oaf_api.m08_workflows.routes import _revision, workflows_router
from oaf_api.m08_workflows.service import PostgresWorkflows
from oaf_api.m08_workflows.types import WorkflowDraftChange
from tests.dbsupport import Install
from tests.m08.harness import RealWorkflowsHarness, plant_test_run


@pytest.fixture
async def harness(install: Install, fresh_db: str) -> AsyncIterator[RealWorkflowsHarness]:
    h = RealWorkflowsHarness(install, fresh_db)
    await h.start()
    try:
        yield h
    finally:
        await h.close()


async def _get(service: PostgresWorkflows, ctx: TenantContext, wf: str, etag: str | None) -> Any:
    app = FastAPI()
    install_error_handler(app)
    app.include_router(workflows_router(service), prefix="/v1")
    app.dependency_overrides[current_context] = lambda: ctx
    headers = {} if etag is None else {"If-None-Match": etag}
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://api.test"
    ) as http:
        return await http.get(f"/v1/workflows/{wf}", headers=headers)


async def test_a_test_ending_changes_the_etag(harness: RealWorkflowsHarness) -> None:
    assert harness.su is not None
    ana = await harness.context("t1", "session", "builder")
    wf = await harness.service.create_workflow(ana, "wf")
    before = await _get(harness.service, ana, wf.id, None)
    assert before.status_code == 200 and before.json()["last_test"] is None
    tag = before.headers["etag"]
    # Nothing changed yet: the poll stays quiet.
    assert (await _get(harness.service, ana, wf.id, tag)).status_code == 304

    run_id = plant_test_run(harness.su, wf.id)  # neither the revision nor the lock moves

    after = await _get(harness.service, ana, wf.id, tag)
    assert after.status_code == 200
    assert after.json()["revision"] == before.json()["revision"]
    assert after.json()["last_test"]["run_id"] == run_id
    assert after.json()["last_test"]["outcome"] == "passed"
    assert after.headers["etag"] != tag
    # And quiet again at the new tag.
    assert (await _get(harness.service, ana, wf.id, after.headers["etag"])).status_code == 304


async def test_a_failed_test_after_a_passed_one_changes_it_again(
    harness: RealWorkflowsHarness,
) -> None:
    assert harness.su is not None
    ana = await harness.context("t1", "session", "builder")
    wf = await harness.service.create_workflow(ana, "wf")
    plant_test_run(harness.su, wf.id)
    passed = await _get(harness.service, ana, wf.id, None)
    plant_test_run(harness.su, wf.id, passed=False)
    failed = await _get(harness.service, ana, wf.id, passed.headers["etag"])
    assert failed.status_code == 200 and failed.json()["last_test"]["outcome"] == "failed"


async def test_a_write_still_reads_only_the_revision_from_the_longer_tag(
    harness: RealWorkflowsHarness,
) -> None:
    assert harness.su is not None
    ana = await harness.context("t1", "session", "builder")
    wf = await harness.service.create_workflow(ana, "wf")
    plant_test_run(harness.su, wf.id)
    tag = (await _get(harness.service, ana, wf.id, None)).headers["etag"]
    assert _revision(tag) == wf.revision
    assert _revision(f"W/{tag}") == wf.revision
    saved = await harness.service.update_workflow_draft(
        ana, wf.id, _revision(tag), WorkflowDraftChange(name="renamed")
    )
    assert saved.revision == wf.revision + 1
