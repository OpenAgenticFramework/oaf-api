# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M8's expression preview and check over the real database and the public routes (oaf-api#59).

The routes are mounted on a bare app with the kernel's error handler and the gateway's
``RateLimitedError`` renderer, so a body's validation, the error shapes and ``Retry-After`` are
what a client sees. Real M8, M1, M13, the kernel expression library and M12's preview limiter;
M9's run reads and M18's files are ``tests/m08/harness.py``'s stand-ins.
"""

from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx2 as httpx
import pytest
from fastapi import FastAPI
from oaf_kernel.context import TenantContext, current_context
from oaf_kernel.contracts.m08_workflows import (
    DEFAULT_BOUNDS,
    PREVIEW_PER_USER_PER_MINUTE,
    PREVIEW_RESULT_MAX_BYTES,
    Bounds,
    Expression,
    RunScope,
    Scope,
    ScopeShape,
    Value,
    WorkflowSettings,
)
from oaf_kernel.errors import install_error_handler
from oaf_kernel.expressions import CelExpressionLibrary
from oaf_kernel.testing.m08_workflows import graph

from oaf_api.m08_workflows.preview import ExpressionPreviews
from oaf_api.m08_workflows.routes import expressions_router, samples_router
from oaf_api.m12_outside_doors.gateway import _render_rate_limited
from oaf_api.m12_outside_doors.rate_limit import PreviewRateLimiter, RateLimitedError
from tests.dbsupport import Install
from tests.m08.harness import RealWorkflowsHarness

STARTED = datetime(2026, 11, 19, 12, 0, tzinfo=UTC)


@pytest.fixture
async def harness(install: Install, fresh_db: str) -> AsyncIterator[RealWorkflowsHarness]:
    h = RealWorkflowsHarness(install, fresh_db)
    await h.start()
    try:
        yield h
    finally:
        await h.close()


class Client:
    """The two expression routes and the sample routes, as one caller."""

    def __init__(
        self,
        h: RealWorkflowsHarness,
        ctx: TenantContext,
        previews: ExpressionPreviews | None = None,
    ) -> None:
        self.h = h
        app = FastAPI()
        install_error_handler(app)
        app.add_exception_handler(RateLimitedError, _render_rate_limited)
        app.include_router(expressions_router(previews or h.previews), prefix="/v1")
        app.include_router(samples_router(h.samples), prefix="/v1")
        app.dependency_overrides[current_context] = lambda: ctx
        self.app = app

    async def post(self, path: str, body: dict[str, Any]) -> httpx.Response:
        await self.h.window.hold()
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self.app), base_url="http://api.test"
        ) as http:
            return await http.post(path, json=body)


def _code(r: httpx.Response) -> str | None:
    body = r.json()
    return body["error"]["code"] if "error" in body else None


def _error_without_request_id(r: httpx.Response) -> dict[str, Any]:
    error = dict(r.json()["error"])
    error.pop("request_id", None)
    return error


async def _workflow(
    h: RealWorkflowsHarness, ctx: TenantContext, settings: WorkflowSettings | None = None
) -> str:
    g = graph(["trigger.webhook:hook", "data.code:keep"], [("hook", "keep")])
    return (await h.service.create_workflow(ctx, "wf", graph=g, settings=settings)).id


async def _run(
    h: RealWorkflowsHarness, ctx: TenantContext, items: list[dict[str, Any]], **kw: Any
) -> tuple[str, str]:
    wf = await _workflow(h, ctx)
    return wf, h.run_data.plant(ctx, wf, node_items={"keep": items}, started_at=STARTED, **kw)


def _by_run(run: str, expression: str, index: int = 0) -> dict[str, Any]:
    return {"expression": expression, "run_id": run, "node_id": "keep", "item_index": index}


# --- the issue's names ---------------------------------------------------------------------


async def test_preview_takes_reference_not_data(harness: RealWorkflowsHarness) -> None:
    """No body field accepts item data: an item, items, data, or anything unknown is
    ``request.validation``, and so is a body with no source or with both. Nothing is read."""
    ana = await harness.context("t1", "session", "builder")
    _, run = await _run(harness, ana, [{"a": 1}])
    client = Client(harness, ana)
    r = await client.post("/v1/expressions/preview", {"expression": "item.a", "item": {"a": 1}})
    # The platform's validation status is the kernel handler's 422 (every route answers a bad
    # body so); the code is the contract's ``request.validation``.
    assert r.status_code == 422 and r.json()["error"]["code"] == "request.validation"
    for body in (
        {**_by_run(run, "item.a"), "items": [{"a": 1}]},
        {**_by_run(run, "item.a"), "data": {"a": 1}},
        {**_by_run(run, "item.a"), "scope_values": {"a": 1}},
        {**_by_run(run, "item.a"), "sample_id": "smp_" + "0" * 32},
        {"expression": "item.a", "scope": "item", "item_index": 0},
        {"expression": "item.a", "run_id": run, "item_index": 0},
        {"expression": "item.a", "run_id": run, "node_id": "keep"},
        {
            "expression": "items.size()",
            "scope": "items",
            "run_id": run,
            "node_id": "keep",
            "item_index": 0,
        },
    ):
        r = await client.post("/v1/expressions/preview", body)
        assert (r.status_code, _code(r)) == (422, "request.validation"), body
    assert harness.run_data.calls == []


async def test_check_reports_field_missing_against_sample_shape(
    harness: RealWorkflowsHarness,
) -> None:
    """Review focus 4: the upstream shape changed, so the mapping's field is missing from the
    current sample; check marks it, with its position, rather than mapping ``null``."""
    ana = await harness.context("t1", "session", "builder")
    wf, run = await _run(harness, ana, [{"name": "a"}])
    sample_without_email = (await harness.samples.pin_sample(ana, wf, run, "keep")).id
    client = Client(harness, ana)
    r = await client.post(
        "/v1/expressions/check",
        {"expression": "{{ item.email }}", "sample_id": sample_without_email},
    )
    assert r.status_code == 200
    p = r.json()["problems"][0]
    assert p["code"] == "expression.field_missing" and p["position"] == {"start": 3, "end": 13}
    ok = await client.post(
        "/v1/expressions/check",
        {"expression": "{{ item.name }}", "sample_id": sample_without_email},
    )
    assert ok.json() == {"problems": [], "type": None}


async def test_preview_refuses_run_caller_cannot_see(harness: RealWorkflowsHarness) -> None:
    """Another tenant's run, an unknown run, a run M9 hides from the caller, a run of a workflow
    the caller cannot read and an agent's run all get the same 404 body: no oracle."""
    ana = await harness.context("t1", "session", "builder")
    stranger = await harness.context("t2", "session", "builder")
    _, theirs = await _run(harness, stranger, [{"a": 1}])
    _, hidden = await _run(harness, ana, [{"a": 1}])
    harness.run_data.hide(hidden)
    gone_wf, of_deleted = await _run(harness, ana, [{"a": 1}])
    await harness.service.delete_workflow(ana, gone_wf)
    agent_run = harness.run_data.plant(
        ana, "agt_" + "1" * 32, node_items={"keep": [{"a": 1}]}, kind="agent"
    )
    client = Client(harness, ana)
    bodies = []
    for run in (theirs, "run_" + "0" * 32, hidden, of_deleted, agent_run):
        r = await client.post("/v1/expressions/preview", _by_run(run, "item.a"))
        assert (r.status_code, _code(r)) == (404, "run.not_found"), run
        bodies.append(_error_without_request_id(r))
    assert all(b == bodies[0] for b in bodies)
    assert "details" not in bodies[0] or not bodies[0]["details"]


async def test_preview_uses_same_library_and_bounds_as_m09(harness: RealWorkflowsHarness) -> None:
    """Preview calls the kernel library with ``DEFAULT_BOUNDS``, on the scope M9 builds for the
    node, and answers what that library answers; its bounds are node errors here too."""
    ana = await harness.context("t1", "session", "builder")
    _, run = await _run(harness, ana, [{"a": 2}])

    class Spy(CelExpressionLibrary):
        seen: list[tuple[str, Bounds]] = []

        def evaluate(
            self, expr: Expression, scope: Scope, bounds: Bounds = DEFAULT_BOUNDS, **kw: Any
        ) -> Value:
            self.seen.append((expr.text, bounds))
            return super().evaluate(expr, scope, bounds, **kw)

    spy = Spy()
    previews = ExpressionPreviews(
        harness.samples, library=spy, limiter=PreviewRateLimiter(harness.engine)
    )
    client = Client(harness, ana, previews)
    r = await client.post("/v1/expressions/preview", _by_run(run, "item.a * 2"))
    assert r.status_code == 200 and r.json() == {"value": 4.0, "type": "double"}
    assert spy.seen == [("item.a * 2", DEFAULT_BOUNDS)]
    # What M9 evaluates for this node and item, with the same library.
    m9 = CelExpressionLibrary()
    scope = Scope(item={"a": 2}, run=RunScope(id=run, workflow_version=1, started_at=STARTED))
    assert m9.evaluate(m9.parse("item.a * 2"), scope, DEFAULT_BOUNDS) == r.json()["value"]
    too_long = "1+" * DEFAULT_BOUNDS.max_length + "1"
    over = await client.post("/v1/expressions/preview", _by_run(run, too_long))
    assert (over.status_code, _code(over)) == (400, "expression.limit_exceeded")
    assert over.json()["error"]["details"]["problem"]["params"]["bound"] == "max_length"


async def test_preview_rate_limited_per_user(harness: RealWorkflowsHarness) -> None:
    """60 previews per minute per user: the 61st is ``expression.preview_rate_limited`` (429) with
    ``Retry-After``; another user still previews; a new minute allows the first again."""
    ana = await harness.context("t1", "session", "builder")
    other = await harness.context("t1", "session", "builder")
    wf, run = await _run(harness, ana, [{"a": 1}])
    harness.share(ana, wf, other)
    client = Client(harness, ana)
    body = _by_run(run, "item.a")
    for _ in range(PREVIEW_PER_USER_PER_MINUTE):
        assert (await client.post("/v1/expressions/preview", body)).status_code == 200
    refused = await client.post("/v1/expressions/preview", body)
    assert (refused.status_code, _code(refused)) == (429, "expression.preview_rate_limited")
    retry = int(refused.headers["Retry-After"])
    assert 1 <= retry <= 60
    assert refused.json()["error"]["details"]["scope"] == "expression_preview_user"
    assert (await Client(harness, other).post("/v1/expressions/preview", body)).status_code == 200
    await harness.advance(timedelta(minutes=1, seconds=1))
    assert (await client.post("/v1/expressions/preview", body)).status_code == 200


async def test_preview_rate_limited_per_tenant(harness: RealWorkflowsHarness) -> None:
    """The tenant's limit is shared by its users and is not another tenant's."""
    ana = await harness.context("t1", "session", "builder")
    ben = await harness.context("t1", "session", "builder")
    stranger = await harness.context("t2", "session", "builder")
    wf, run = await _run(harness, ana, [{"a": 1}])
    harness.share(ana, wf, ben)
    _, theirs = await _run(harness, stranger, [{"a": 1}])
    previews = ExpressionPreviews(
        harness.samples,
        library=harness.service.library,
        limiter=PreviewRateLimiter(harness.engine, per_user=10, per_tenant=3),
    )
    for _ in range(2):
        r = await Client(harness, ana, previews).post(
            "/v1/expressions/preview", _by_run(run, "item.a")
        )
        assert r.status_code == 200
    assert (
        await Client(harness, ben, previews).post("/v1/expressions/preview", _by_run(run, "item.a"))
    ).status_code == 200
    refused = await Client(harness, ben, previews).post(
        "/v1/expressions/preview", _by_run(run, "item.a")
    )
    assert _code(refused) == "expression.preview_rate_limited"
    assert refused.json()["error"]["details"]["scope"] == "expression_preview_tenant"
    assert (
        await Client(harness, stranger, previews).post(
            "/v1/expressions/preview", _by_run(theirs, "item.a")
        )
    ).status_code == 200


async def test_preview_result_capped(harness: RealWorkflowsHarness) -> None:
    ana = await harness.context("t1", "session", "builder")
    big = "y" * (PREVIEW_RESULT_MAX_BYTES + 1)
    _, run = await _run(harness, ana, [{"s": big, "t": "y" * (PREVIEW_RESULT_MAX_BYTES - 2)}])
    client = Client(harness, ana)
    r = await client.post("/v1/expressions/preview", _by_run(run, "item.s"))
    assert (r.status_code, _code(r)) == (400, "expression.limit_exceeded")
    assert r.json()["error"]["details"]["problem"]["params"]["bound"] == "preview_result"
    # Exactly 64 KiB as compact JSON (the two quotes included) is not over the cap.
    fits = await client.post("/v1/expressions/preview", _by_run(run, "item.t"))
    assert fits.status_code == 200 and fits.json()["type"] == "string"


async def test_large_sample_stored_as_file(harness: RealWorkflowsHarness) -> None:
    """A sample over the threshold is a file; preview by that sample reads it back from M18."""
    ana = await harness.context("t1", "session", "builder")
    harness.run_data.threshold_mb = 1
    wf, run = await _run(harness, ana, [{"b": "x" * (1024 * 1024)}, {"b": "second"}])
    client = Client(harness, ana)
    pinned = await client.post(f"/v1/workflows/{wf}/samples", {"run_id": run, "node_id": "keep"})
    assert pinned.status_code == 201
    sample = pinned.json()
    assert sample["items"] is None and sample["file_id"] and sample["item_count"] == 2
    r = await client.post(
        "/v1/expressions/preview",
        {"expression": "item.b", "sample_id": sample["id"], "item_index": 1},
    )
    assert r.json() == {"value": "second", "type": "string"}


# --- the rest of section 3 -----------------------------------------------------------------


async def test_preview_by_sample_uses_its_source_runs_time_after_the_run_is_gone(
    harness: RealWorkflowsHarness,
) -> None:
    """Expression time is the source run's ``started_at``, kept with the sample: the sample still
    previews after M9 has swept the run."""
    ana = await harness.context("t1", "session", "builder")
    wf, run = await _run(harness, ana, [{"a": 1}, {"a": 2}])
    sample = await harness.samples.pin_sample(ana, wf, run, "keep")
    harness.run_data.forget(run)
    client = Client(harness, ana)
    r = await client.post(
        "/v1/expressions/preview",
        {"expression": "string(run.started_at)", "sample_id": sample.id, "item_index": 0},
    )
    assert r.status_code == 200 and r.json()["value"].startswith("2026-11-19T12:00:00")
    every = await client.post(
        "/v1/expressions/preview",
        {"expression": "items.map(i, i.a)", "scope": "items", "sample_id": sample.id},
    )
    assert every.json() == {"value": [1.0, 2.0], "type": "list"}
    past = await client.post(
        "/v1/expressions/preview", {"expression": "item.a", "sample_id": sample.id, "item_index": 2}
    )
    assert (past.status_code, _code(past)) == (422, "request.validation")


async def test_preview_errors_carry_their_problem_and_position(
    harness: RealWorkflowsHarness,
) -> None:
    ana = await harness.context("t1", "session", "builder")
    _, run = await _run(harness, ana, [{"name": "a"}])
    client = Client(harness, ana)
    r = await client.post("/v1/expressions/preview", _by_run(run, "{{ item.email }}"))
    assert (r.status_code, _code(r)) == (400, "expression.field_missing")
    problem = r.json()["error"]["details"]["problem"]
    assert problem["params"]["field"] == "email"
    syntax = await client.post("/v1/expressions/preview", _by_run(run, "item.("))
    assert (syntax.status_code, _code(syntax)) == (400, "expression.syntax")
    assert syntax.json()["error"]["details"]["problem"]["position"] is not None


async def test_preview_of_a_summary_only_run_is_run_data_not_kept(
    harness: RealWorkflowsHarness,
) -> None:
    ana = await harness.context("t1", "session", "builder")
    _, run = await _run(harness, ana, [{"a": 1}], summary_only=True)
    r = await Client(harness, ana).post("/v1/expressions/preview", _by_run(run, "item.a"))
    assert (r.status_code, _code(r)) == (409, "workflow.run_data_not_kept")


async def test_preview_reads_the_drafts_vars(harness: RealWorkflowsHarness) -> None:
    ana = await harness.context("t1", "session", "builder")
    wf = await _workflow(harness, ana, WorkflowSettings(vars={"greeting": "hi"}))
    run = harness.run_data.plant(ana, wf, node_items={"keep": [{"who": "ana"}]})
    client = Client(harness, ana)
    r = await client.post(
        "/v1/expressions/preview", _by_run(run, "{{ vars.greeting }} {{ item.who }}")
    )
    assert r.json() == {"value": "hi ana", "type": "string"}
    checked = await client.post(
        "/v1/expressions/check",
        {"expression": "{{ vars.nope }}", "run_id": run, "node_id": "keep"},
    )
    assert checked.json()["problems"][0]["code"] == "expression.field_missing"


async def test_sample_the_caller_cannot_see_is_not_found_alike(
    harness: RealWorkflowsHarness,
) -> None:
    ana = await harness.context("t1", "session", "builder")
    stranger = await harness.context("t2", "session", "builder")
    wf, run = await _run(harness, ana, [{"a": 1}])
    sample = await harness.samples.pin_sample(ana, wf, run, "keep")
    client = Client(harness, stranger)
    theirs = await client.post(
        "/v1/expressions/preview", {"expression": "item.a", "sample_id": sample.id, "item_index": 0}
    )
    unknown = await client.post(
        "/v1/expressions/preview",
        {"expression": "item.a", "sample_id": "smp_" + "0" * 32, "item_index": 0},
    )
    assert _code(theirs) == _code(unknown) == "sample.not_found"
    assert _error_without_request_id(theirs) == _error_without_request_id(unknown)
    checked = await client.post(
        "/v1/expressions/check", {"expression": "item.a", "sample_id": sample.id}
    )
    assert _code(checked) == "sample.not_found"


async def test_check_by_shape_by_run_or_parse_only(harness: RealWorkflowsHarness) -> None:
    ana = await harness.context("t1", "session", "builder")
    _, run = await _run(harness, ana, [{"name": "a"}])
    client = Client(harness, ana)
    shape = ScopeShape(item={"type": "object", "properties": {"n": {"type": "number"}}})
    by_shape = await client.post(
        "/v1/expressions/check",
        {"expression": "item.x", "scope_shape": shape.model_dump(mode="json")},
    )
    assert by_shape.json()["problems"][0]["code"] == "expression.field_missing"
    by_run = await client.post(
        "/v1/expressions/check", {"expression": "item.email", "run_id": run, "node_id": "keep"}
    )
    assert by_run.json()["problems"][0]["position"] == {"start": 0, "end": 10}
    parse_only = await client.post("/v1/expressions/check", {"expression": "item.anything"})
    assert parse_only.json() == {"problems": [], "type": None}
    broken = await client.post("/v1/expressions/check", {"expression": "item.("})
    assert broken.json()["problems"][0]["code"] == "expression.syntax"
    both = await client.post(
        "/v1/expressions/check",
        {
            "expression": "item.a",
            "scope_shape": shape.model_dump(mode="json"),
            "run_id": run,
            "node_id": "keep",
        },
    )
    assert _code(both) == "request.validation"
    assert (
        _code(await client.post("/v1/expressions/check", {"expression": "1", "item": {"a": 1}}))
        == "request.validation"
    )


async def test_expression_routes_take_the_assistants_run_to_m1(
    harness: RealWorkflowsHarness,
) -> None:
    """``run (on-behalf-of)`` is a kind section 3 lists for both routes, so M8 does not refuse it
    as a kind (``auth.credential_kind_not_accepted``, as the sample routes do): the decision is
    M1's. Today M1 refuses the assistant's run ``workflow.read`` whatever its operation list
    (its run scope is ``pinned_child``; oaf-kernel#210 is what lets it read workflows), so both
    answers are M1's ``auth.forbidden``."""
    from oaf_kernel.contracts.m01_identity import CURRENT_OPERATION

    ana = await harness.context("t1", "session", "builder")
    shape = ScopeShape(item={"type": "object", "properties": {"n": {"type": "number"}}})
    body = {"expression": "item.x", "scope_shape": shape.model_dump(mode="json")}
    for allowed in (frozenset({"checkExpression"}), frozenset({"getWorkflow"})):
        run = await harness.assistant(ana, allowed=allowed)
        token = CURRENT_OPERATION.set("checkExpression")
        try:
            r = await Client(harness, run).post("/v1/expressions/check", body)
        finally:
            CURRENT_OPERATION.reset(token)
        assert (r.status_code, _code(r)) == (403, "auth.forbidden"), allowed


async def test_preview_of_a_non_finite_number_is_a_typed_error(
    harness: RealWorkflowsHarness,
) -> None:
    """``x / 0.0`` is infinity in CEL and JSON has no such number: ``expression.type_mismatch``,
    never a 500."""
    ana = await harness.context("t1", "session", "builder")
    _, run = await _run(harness, ana, [{"a": 1}])
    client = Client(harness, ana)
    for expression in ("item.a / 0.0", "0.0 / 0.0"):
        r = await client.post("/v1/expressions/preview", _by_run(run, expression))
        assert (r.status_code, _code(r)) == (400, "expression.type_mismatch"), expression
