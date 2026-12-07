# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""An alert whose rule's channel is a workflow (oaf-api#64; glue#372, P4S-40).

Real here: M13's routes and ``raise_alert``, the three definers of ``oaf/0031_alert_jobs`` and
``m13_observability/0015_alert_jobs``, M8 (the served app's ``PostgresWorkflows``: the workflow is
made and published over HTTP, and the delivery reads ``current_published`` under the bound job
credential) and M1's ``authorize``. M9 is oaf-orchestrator's and not in this database, so
``start_run`` is the stand-in ``_M9``, which does what oaf-orchestrator#114's bound check does:
``workflow.run`` on the workflow through the real M1, the version held to ``current_published``,
and one run per idempotency key.
"""

from collections.abc import AsyncIterator
from typing import Any

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import CURRENT_OPERATION, Target, TargetRef
from oaf_kernel.contracts.m08_workflows import ACTIONS as M08_ACTIONS
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id, to_uuid
from oaf_kernel.testing.m08_workflows import graph

from oaf_api.m13_observability.alerts import AlertWorkflowDelivery, alert_run_key
from tests.dbsupport import Install
from tests.m08.harness import plant_test_run
from tests.m13.harness import RealObservabilityHarness
from tests.m13.test_routes import _code, _Served


@pytest.fixture
async def harness(install: Install, fresh_db: str) -> AsyncIterator[RealObservabilityHarness]:
    h = RealObservabilityHarness(install, fresh_db)
    await h.start()
    # ``workflow.run``, which the stand-in M9 authorizes through the real M1.
    h.m01.registry.declare(tuple(s for s in M08_ACTIONS if s.name == "workflow.run"))
    try:
        yield h
    finally:
        await h.close()


async def workflow_over_http(served: _Served, admin: TenantContext, *, publish: bool = True) -> str:
    """A workflow of ``admin``'s tenant made through ``createWorkflow`` and, unless told not to,
    published through ``publishWorkflow``: the rows M8 itself writes."""
    body = {"name": "on-alert", "graph": graph(["trigger.workflow:entry"]).model_dump(mode="json")}
    made = await served._client.post("/v1/workflows", headers=served._auth(admin), json=body)
    assert made.status_code == 201, made.text
    workflow = str(made.json()["id"])
    if publish:
        await publish_over_http(served, admin, workflow)
    return workflow


async def publish_over_http(served: _Served, admin: TenantContext, workflow: str) -> None:
    # Publish needs a passing test of the draft (M08 step 10b, OpenAgenticFramework#628); these
    # tests are about the alert channel, so one is planted as the run-end job would leave it.
    plant_test_run(served._harness.m01.su, workflow)
    auth = served._auth(admin)
    current = await served._client.get(f"/v1/workflows/{workflow}", headers=auth)
    assert current.status_code == 200, current.text
    published = await served._client.post(
        f"/v1/workflows/{workflow}/publish",
        headers={**auth, "If-Match": current.headers["ETag"]},
        json={},
    )
    assert published.status_code == 201, published.text


class _M9:
    """M9's ``start_run`` as oaf-orchestrator holds an alert job to it, and M8's real read."""

    def __init__(self, harness: RealObservabilityHarness, served: _Served) -> None:
        self._harness = harness
        self._served = served
        self.calls: list[dict[str, Any]] = []
        self.runs: dict[str, str] = {}
        self.fail_after_start = 0

    async def current_published(self, ctx: TenantContext, workflow_id: str) -> int:
        token = CURRENT_OPERATION.set("current_published")
        try:
            ref = await self._served.app.state.workflows.current_published(ctx, workflow_id)
        finally:
            CURRENT_OPERATION.reset(token)
        return int(ref.version)

    async def start_run(
        self,
        ctx: TenantContext,
        workflow_id: str,
        version: int,
        run_input: dict[str, Any],
        key: str,
    ) -> None:
        target = Target(ref=TargetRef(kind="workflow", id=workflow_id))
        await self._harness.authorizer.authorize(ctx, "workflow.run", target)
        if await self.current_published(ctx, workflow_id) != version:
            raise ApiError("run.definition_not_published", status=409)
        self.calls.append(
            {
                "workflow": workflow_id,
                "version": version,
                "input": run_input,
                "key": key,
                "credential": ctx.credential_hash.get_secret_value()
                if ctx.credential_hash
                else None,
            }
        )
        self.runs.setdefault(key, new_id("run"))
        if self.fail_after_start:
            self.fail_after_start -= 1
            raise ConnectionError("the reply was lost after the run was made")


async def _deliver_all(delivery: AlertWorkflowDelivery) -> int:
    took = 0
    for _ in range(20):
        if not await delivery.run_once():
            return took
        took += 1
    raise AssertionError("the alert queue never drained")


def _alerts(harness: RealObservabilityHarness) -> list[tuple[str, str]]:
    rows = harness.su.execute(
        "SELECT condition, delivery_state FROM m13_observability.alerts ORDER BY seq"
    ).fetchall()
    return [(str(r[0]), str(r[1])) for r in rows]


def _jobs(harness: RealObservabilityHarness) -> list[tuple[Any, ...]]:
    return harness.su.execute(
        "SELECT id, state, attempts, alert_rule_id, workflow_id, credential_id FROM oaf.jobs "
        "WHERE kind = 'alert_workflow' ORDER BY created_at"
    ).fetchall()


async def _workflow_rule(served: _Served, admin: TenantContext, workflow: str) -> str:
    made = await served.call(
        "POST",
        "/v1/alert-rules",
        ctx=admin,
        body={"condition": "workflow_failed", "channel": "workflow", "target": [workflow]},
    )
    assert made.status_code == 201, made.text
    return str(made.json()["id"])


async def test_alert_rule_with_workflow_channel_starts_one_run(
    harness: RealObservabilityHarness,
) -> None:
    """A failing workflow with a workflow-channel rule starts exactly one run in 24 hours, under a
    job credential bound to the rule, at the workflow's live version."""
    async with await _Served(harness).__aenter__() as served:
        admin = await served.bearer_for("a", "admin")
        workflow = await workflow_over_http(served, admin)
        rule = await _workflow_rule(served, admin, workflow)
        m9 = _M9(harness, served)
        delivery = AlertWorkflowDelivery(harness.worker_engine, m9)
        failing = "wf_" + "1" * 32
        await harness.raise_alert("a", "workflow_failed", "workflow", failing)
        assert await _deliver_all(delivery) == 1
        # The same failure again inside the window: counted, no second job, no second run.
        await harness.raise_alert("a", "workflow_failed", "workflow", failing)
        assert await _deliver_all(delivery) == 0
    [alert] = harness.su.execute(
        "SELECT id, times_raised, delivery_state FROM m13_observability.alerts"
    ).fetchall()
    assert (alert[1], alert[2]) == (2, "delivered")
    assert [c["key"] for c in m9.calls] == [alert_run_key(alert[0])]
    assert len(m9.runs) == 1
    [call] = m9.calls
    assert (call["workflow"], call["version"]) == (workflow, 1)
    assert call["input"] == {
        "alert_id": "alt_" + alert[0].hex,
        "condition": "workflow_failed",
        "subject_kind": "workflow",
        "subject_id": failing,
    }
    # The credential the run was started under: a job bound to this rule and its one workflow,
    # revoked once the job finished. Nothing is mailed for a workflow rule.
    [job] = _jobs(harness)
    assert (job[1], job[2]) == ("done", 1)
    assert (job[3], job[4]) == (to_uuid(rule, "alr"), to_uuid(workflow, "wf"))
    cred = harness.su.execute(
        "SELECT hash, kind, subject_id, bound_source_kind, bound_source_id, bound_scope, revoked "
        "FROM oaf.credentials WHERE credential_id = %s",
        (job[5],),
    ).fetchone()
    assert cred is not None
    assert cred[0] == call["credential"]
    assert cred[1:5] == ("job", job[0], "alert_rule", to_uuid(rule, "alr"))
    assert cred[5] == {
        "alert_rule_id": str(to_uuid(rule, "alr")),
        "workflow_id": str(to_uuid(workflow, "wf")),
    }
    assert cred[6] is True
    assert harness.email.queued == []


async def test_alert_workflow_channel_refuses_unpublished_workflow(
    harness: RealObservabilityHarness,
) -> None:
    """A draft workflow (made, never published) is no target: ``alert.channel_unavailable``, and
    no rule is written."""
    async with await _Served(harness).__aenter__() as served:
        admin = await served.bearer_for("a", "admin")
        draft = await workflow_over_http(served, admin, publish=False)
        refused = await served.call(
            "POST",
            "/v1/alert-rules",
            ctx=admin,
            body={"condition": "workflow_failed", "channel": "workflow", "target": [draft]},
        )
        assert (refused.status_code, _code(refused)) == (400, "alert.channel_unavailable")
    assert harness.su.execute("SELECT count(*) FROM m13_observability.alert_rules").fetchone() == (
        0,
    )


async def test_a_retried_delivery_starts_no_second_run(harness: RealObservabilityHarness) -> None:
    """The run is made but the reply is lost: the job goes back to the queue, the next attempt
    holds a fresh credential (the first is revoked) and sends the same key, so M9 answers the run
    it already has and the alert is delivered once."""
    async with await _Served(harness).__aenter__() as served:
        admin = await served.bearer_for("a", "admin")
        workflow = await workflow_over_http(served, admin)
        await _workflow_rule(served, admin, workflow)
        m9 = _M9(harness, served)
        m9.fail_after_start = 1
        delivery = AlertWorkflowDelivery(harness.worker_engine, m9)
        await harness.raise_alert("a", "workflow_failed", "workflow", "wf_" + "2" * 32)
        assert await _deliver_all(delivery) == 1
        [job] = _jobs(harness)
        assert (job[1], job[2]) == ("queued", 1)
        assert _alerts(harness) == [("workflow_failed", "pending")]
        first = job[5]
        # The back-off has passed.
        harness.su.execute("UPDATE oaf.jobs SET not_before = now() WHERE id = %s", (job[0],))
        assert await _deliver_all(delivery) == 1
    [job] = _jobs(harness)
    assert (job[1], job[2]) == ("done", 2)
    assert job[5] != first
    revoked = harness.su.execute(
        "SELECT revoked FROM oaf.credentials WHERE credential_id = %s", (first,)
    ).fetchone()
    assert revoked == (True,)
    assert len(m9.calls) == 2
    assert m9.calls[0]["key"] == m9.calls[1]["key"]
    assert m9.calls[0]["credential"] != m9.calls[1]["credential"]
    assert len(m9.runs) == 1
    assert _alerts(harness) == [("workflow_failed", "delivered")]


async def test_a_workflow_stopped_after_the_rule_settles_not_configured(
    harness: RealObservabilityHarness,
) -> None:
    """Stopped between the rule and the alert: M8 answers ``workflow.not_published`` to the bound
    job, the alert is ``not_configured``, no run starts and the job is done, not retried."""
    async with await _Served(harness).__aenter__() as served:
        admin = await served.bearer_for("a", "admin")
        workflow = await workflow_over_http(served, admin)
        await _workflow_rule(served, admin, workflow)
        stopped = await served.call("POST", f"/v1/workflows/{workflow}/stop", ctx=admin, body={})
        assert stopped.status_code == 200, stopped.text
        m9 = _M9(harness, served)
        delivery = AlertWorkflowDelivery(harness.worker_engine, m9)
        await harness.raise_alert("a", "workflow_failed", "workflow", "wf_" + "3" * 32)
        assert await _deliver_all(delivery) == 1
    assert m9.calls == [] and m9.runs == {}
    assert _alerts(harness) == [("workflow_failed", "not_configured")]
    [job] = _jobs(harness)
    assert (job[1], job[2]) == ("done", 1)


async def test_the_bound_credential_starts_no_other_workflow(
    harness: RealObservabilityHarness,
) -> None:
    """The job's credential is refused ``workflow.run`` and ``current_published`` on another
    published workflow of the same tenant; the control is its own workflow."""
    async with await _Served(harness).__aenter__() as served:
        admin = await served.bearer_for("a", "admin")
        mine = await workflow_over_http(served, admin)
        other = await workflow_over_http(served, admin)
        await _workflow_rule(served, admin, mine)
        seen: dict[str, Any] = {}

        class _Probe(_M9):
            async def start_run(
                self,
                ctx: TenantContext,
                workflow_id: str,
                version: int,
                run_input: dict[str, Any],
                key: str,
            ) -> None:
                for name, wf in (("mine", mine), ("other", other)):
                    try:
                        await _M9.start_run(self, ctx, wf, version, run_input, f"{key}:{name}")
                        seen[name] = "started"
                    except ApiError as exc:
                        seen[name] = exc.code
                try:
                    await self.current_published(ctx, other)
                    seen["read other"] = "read"
                except ApiError as exc:
                    seen["read other"] = exc.code

        await harness.raise_alert("a", "workflow_failed", "workflow", "wf_" + "4" * 32)
        probe = AlertWorkflowDelivery(harness.worker_engine, _Probe(harness, served))
        assert await _deliver_all(probe) == 1
    assert seen == {"mine": "started", "other": "auth.forbidden", "read other": "auth.forbidden"}


async def test_a_lapsed_lease_revokes_the_earlier_credential_before_the_next_exists(
    harness: RealObservabilityHarness,
) -> None:
    """A worker that died holding the job never finishes it: once the lease and its back-off have
    run out the job is taken again, and the dead holder's credential is revoked first."""
    async with await _Served(harness).__aenter__() as served:
        admin = await served.bearer_for("a", "admin")
        workflow = await workflow_over_http(served, admin)
        await _workflow_rule(served, admin, workflow)
        await harness.raise_alert("a", "workflow_failed", "workflow", "wf_" + "5" * 32)
    take = "SELECT job_id, credential FROM oaf.dequeue_alert_job()"
    async with harness.worker_engine.begin() as conn:
        first = (await conn.exec_driver_sql(take)).one()
    [job] = _jobs(harness)
    held = job[5]
    assert job[1] == "taken"
    harness.su.execute(
        "UPDATE oaf.jobs SET lease_until = now() - interval '1 minute' WHERE id = %s", (job[0],)
    )
    async with harness.worker_engine.begin() as conn:
        second = (await conn.exec_driver_sql(take)).one()
    assert second[0] == first[0] and second[1] != first[1]
    [job] = _jobs(harness)
    assert (job[1], job[2]) == ("taken", 2) and job[5] != held
    rows = dict(
        harness.su.execute(
            "SELECT credential_id, revoked FROM oaf.credentials WHERE credential_id IN (%s, %s)",
            (held, job[5]),
        ).fetchall()
    )
    assert rows == {held: True, job[5]: False}
