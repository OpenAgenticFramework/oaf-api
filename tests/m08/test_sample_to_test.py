# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""``createWorkflowTestFromSample`` over the real database (oaf-api#520).

The suite's ``test_sample_to_test_in_one_call`` runs in ``tests/contract/test_m08_real.py``. These
measure what it does not reach: the route itself, the lock and revision of a draft write, a sample
that is not this workflow's, a sample whose run has been swept, one pinned before its run's input
was kept, one stored as a file, and the audit.
"""

import json
from collections.abc import AsyncIterator
from typing import Any

import httpx2 as httpx
import pytest
from fastapi import FastAPI
from oaf_kernel.context import TenantContext, current_context
from oaf_kernel.contracts.m09_orchestrator import BYTES_PER_MB
from oaf_kernel.errors import ApiError, install_error_handler
from oaf_kernel.pagination import PageParams
from oaf_kernel.testformat import ExactFields
from oaf_kernel.testing.m08_workflows import graph

from oaf_api.m08_workflows.routes_tests import workflow_tests_router
from oaf_api.m08_workflows.tests_runner import sample_assertions
from tests.dbsupport import Install
from tests.m08.harness import RealWorkflowsHarness

ITEMS = [{"email": "a@example.com", "vip": True}]


@pytest.fixture
async def harness(install: Install, fresh_db: str) -> AsyncIterator[RealWorkflowsHarness]:
    h = RealWorkflowsHarness(install, fresh_db)
    await h.start()
    try:
        yield h
    finally:
        await h.close()


async def _code(awaitable: Any) -> str | None:
    try:
        await awaitable
    except ApiError as exc:
        return exc.code
    return None


async def _workflow(h: RealWorkflowsHarness, ctx: TenantContext) -> str:
    g = graph(["trigger.webhook:hook", "data.code:keep"], [("hook", "keep")])
    return (await h.service.create_workflow(ctx, "wf", graph=g)).id


async def _sample(
    h: RealWorkflowsHarness,
    ctx: TenantContext,
    wf: str,
    items: list[dict[str, Any]] | None = None,
    input: dict[str, Any] | None = None,
) -> tuple[str, str]:
    """A run of ``wf`` that kept its data, and a sample pinned from its ``keep`` node."""
    run = h.run_data.plant(
        ctx, wf, node_items={"keep": ITEMS if items is None else items}, input=input or {"q": "in"}
    )
    return run, (await h.samples.pin_sample(ctx, wf, run, "keep")).id


def _tests(h: RealWorkflowsHarness, wf: str) -> int:
    row = h.su.execute(
        "SELECT count(*) FROM m08_workflows.workflow_tests WHERE workflow_id = %s",
        (h.row_id(wf),),
    ).fetchone()
    assert row is not None
    return int(row[0])


async def _post(
    h: RealWorkflowsHarness, ctx: TenantContext, path: str, body: Any = None
) -> httpx.Response:
    app = FastAPI()
    install_error_handler(app)
    app.include_router(workflow_tests_router(h.tests), prefix="/v1")
    app.dependency_overrides[current_context] = lambda: ctx
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://api.test") as http:
        if body is None:
            return await http.post(path)
        return await http.post(path, json=body)


async def test_the_route_makes_a_test_in_one_call_and_moves_the_revision(
    harness: RealWorkflowsHarness,
) -> None:
    ana = await harness.context("t1", "session", "builder")
    wf = await _workflow(harness, ana)
    _, smp = await _sample(harness, ana, wf)
    before = harness.revision(wf)
    r = await _post(harness, ana, f"/v1/workflows/{wf}/samples/{smp}/to-test")
    assert r.status_code == 201, r.text
    made = r.json()
    assert made["id"].startswith("wtst_") and made["workflow_id"] == wf
    assert made["name"] == f"from sample {smp}"
    assert made["node_id"] == "keep" and made["input"] == {"q": "in"}
    assert made["assertions"] == [
        {
            "type": "exact_fields",
            "fields": {"items.0.email": "a@example.com", "items.0.vip": True},
        }
    ]
    assert harness.revision(wf) == before + 1
    # A name in the body is the test's name; the test is one ``listWorkflowTests`` lists.
    named = await _post(harness, ana, f"/v1/workflows/{wf}/samples/{smp}/to-test", {"name": "vip"})
    assert named.status_code == 201 and named.json()["name"] == "vip"
    listed = await harness.tests.list_tests(ana, wf, PageParams(limit=10))
    assert [t.id for t in listed.items] == [made["id"], named.json()["id"]]
    # Anything else in the body is refused (here FastAPI's own 422; the gateway words it as
    # ``request.validation``).
    bad = await _post(harness, ana, f"/v1/workflows/{wf}/samples/{smp}/to-test", {"input": {}})
    assert bad.status_code == 422
    assert _tests(harness, wf) == 2


async def test_it_needs_the_lock_and_writes_nothing_without_it(
    harness: RealWorkflowsHarness,
) -> None:
    ana = await harness.context("t1", "session", "builder")
    wf = await _workflow(harness, ana)
    _, smp = await _sample(harness, ana, wf)
    await harness.service.release_lock(ana, wf)
    before = harness.revision(wf)
    code = await _code(harness.tests.create_test_from_sample(ana, wf, smp))
    assert code == "workflow.lock_not_held"
    assert harness.revision(wf) == before and _tests(harness, wf) == 0
    await harness.service.acquire_lock(ana, wf)
    assert (await harness.tests.create_test_from_sample(ana, wf, smp)).node_id == "keep"


async def test_a_sample_that_is_not_this_workflows_is_not_found(
    harness: RealWorkflowsHarness,
) -> None:
    ana = await harness.context("t1", "session", "builder")
    wf = await _workflow(harness, ana)
    other = await _workflow(harness, ana)
    _, theirs = await _sample(harness, ana, other)
    assert await _code(harness.tests.create_test_from_sample(ana, wf, theirs)) == (
        "sample.not_found"
    )
    unknown = "smp_" + "0" * 32
    assert await _code(harness.tests.create_test_from_sample(ana, wf, unknown)) == (
        "sample.not_found"
    )
    assert await _code(harness.tests.create_test_from_sample(ana, wf, "nonsense")) == (
        "sample.not_found"
    )
    # Another tenant's workflow is not found before any sample is read.
    bea = await harness.context("t2", "session", "builder")
    assert await _code(harness.tests.create_test_from_sample(bea, other, theirs)) == (
        "workflow.not_found"
    )
    assert _tests(harness, wf) == 0 and _tests(harness, other) == 0


async def test_the_input_outlives_the_source_run(harness: RealWorkflowsHarness) -> None:
    """The run's input is copied onto the sample when it is pinned, so a swept run still gives
    its test; M9 is not asked again."""
    ana = await harness.context("t1", "session", "builder")
    wf = await _workflow(harness, ana)
    run, smp = await _sample(harness, ana, wf, input={"order": 7})
    harness.run_data.forget(run)
    calls = len(harness.run_data.calls)
    made = await harness.tests.create_test_from_sample(ana, wf, smp)
    assert made.input == {"order": 7}
    assert harness.run_data.calls[calls:] == []


async def test_a_sample_pinned_before_the_input_was_kept_reads_its_run(
    harness: RealWorkflowsHarness,
) -> None:
    """A row with no ``source_run_input`` (pinned before ``0004_sample_run_input``) reads that
    run's input from M9 under the caller's credential; once the run is gone it is
    ``run.not_found``, and nothing is written."""
    ana = await harness.context("t1", "session", "builder")
    wf = await _workflow(harness, ana)
    run, smp = await _sample(harness, ana, wf, input={"old": True})
    harness.su.execute("UPDATE m08_workflows.pinned_samples SET source_run_input = NULL")
    harness.su.commit()
    assert (await harness.tests.create_test_from_sample(ana, wf, smp)).input == {"old": True}
    assert ("get_run", run) in harness.run_data.calls
    harness.run_data.forget(run)
    assert await _code(harness.tests.create_test_from_sample(ana, wf, smp)) == "run.not_found"
    assert _tests(harness, wf) == 1


async def test_a_run_that_reported_no_input_gives_no_test(
    harness: RealWorkflowsHarness,
) -> None:
    """A run that kept its items but reports no input is pinned with no ``source_run_input``,
    and the test it would make is refused (``workflow.run_data_not_kept``), never one whose input
    is an invented ``{}``."""
    ana = await harness.context("t1", "session", "builder")
    wf = await _workflow(harness, ana)
    run = harness.run_data.plant(ana, wf, node_items={"keep": ITEMS})
    tenant, planted, items = harness.run_data.runs[run]
    harness.run_data.runs[run] = (tenant, planted.model_copy(update={"input": None}), items)
    smp = (await harness.samples.pin_sample(ana, wf, run, "keep")).id
    row = harness.su.execute(
        "SELECT source_run_input FROM m08_workflows.pinned_samples WHERE workflow_id = %s",
        (harness.row_id(wf),),
    ).fetchone()
    assert row is not None and row[0] is None
    code = await _code(harness.tests.create_test_from_sample(ana, wf, smp))
    assert code == "workflow.run_data_not_kept"
    assert _tests(harness, wf) == 0


async def test_a_sample_stored_as_a_file_is_read_back_through_m18(
    harness: RealWorkflowsHarness,
) -> None:
    ana = await harness.context("t1", "session", "builder")
    wf = await _workflow(harness, ana)
    harness.run_data.threshold_mb = 1
    big = [{"b": "x" * BYTES_PER_MB}, {"b": "small"}]
    _, smp = await _sample(harness, ana, wf, items=big)
    row = harness.su.execute(
        "SELECT items IS NULL, file_id IS NOT NULL FROM m08_workflows.pinned_samples"
    ).fetchone()
    assert row == (True, True)
    made = await harness.tests.create_test_from_sample(ana, wf, smp)
    assert made.assertions == [
        ExactFields(fields={"items.0.b": "x" * BYTES_PER_MB, "items.1.b": "small"})
    ]


async def test_it_is_audited_by_ids_never_items(harness: RealWorkflowsHarness) -> None:
    ana = await harness.context("t1", "session", "builder")
    wf = await _workflow(harness, ana)
    _, smp = await _sample(harness, ana, wf)
    made = await harness.tests.create_test_from_sample(ana, wf, smp)
    rows = harness.su.execute(
        "SELECT after FROM m13_observability.audit_entries WHERE action = 'workflows.test.created'"
    ).fetchall()
    assert [r[0] for r in rows] == [{"test_id": made.id, "sample_id": smp}]
    assert "a@example.com" not in json.dumps([r[0] for r in rows])


def test_sample_assertions_reach_every_field_or_the_whole_item() -> None:
    assert sample_assertions([{"a": 1, "b": {"c": 2}}, {"a": 3}]) == [
        ExactFields(fields={"items.0.a": 1, "items.0.b": {"c": 2}, "items.1.a": 3})
    ]
    # A field name no path can reach asserts that item whole.
    assert sample_assertions([{"a.b": 1}, {"": 2}, {"ok": 3}]) == [
        ExactFields(fields={"items.0": {"a.b": 1}, "items.1": {"": 2}, "items.2.ok": 3})
    ]
    # No fields at all: the items as they were.
    assert sample_assertions([]) == [ExactFields(fields={"items": []})]
    assert sample_assertions([{}]) == [ExactFields(fields={"items": [{}]})]
