# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""An alert rule's bound ``job`` in M01 (M01, M08 and M09 *Amendments (2026-11-20, glue#372)*,
P4S-40; oaf-api#64).

M13 delivers an alert whose channel is a workflow by starting that workflow under a ``job`` bound to
the rule: ``bound_source_kind = "alert_rule"``, ``bound_scope = {"alert_rule_id", "workflow_id"}``.
M01's part:

* **reach** (authorize step 1): ``workflow.run`` on the rule's one workflow, and ``workflow.read``
  of it only while serving ``current_published`` or ``get_frozen``; nothing else, not even another
  ``job_ok`` action. A plain job is refused ``workflow.run`` (``BOUND_ONLY_ACTIONS``) and keeps
  every other ``job_ok`` action;
* **record_run_scope**: one run of its own workflow, with no trigger named.

The credential is planted by the harness (``alert_rule_job``), standing in for
``oaf.dequeue_job()``'s bound mint, which M13's delivery half builds. Each refusal has its
control in the same test.
"""

import pytest
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import CURRENT_OPERATION, RunScope, Target, TargetRef
from oaf_kernel.contracts.m08_workflows import ACTIONS as M08_ACTIONS
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import new_id

from tests.m01.harness import RealM01Harness

WF = "wf_" + "a" * 32
OTHER = "wf_" + "b" * 32


async def _alert_job(
    harness: RealM01Harness, tenant: str, workflow_id: str | None, source_kind: str = "alert_rule"
) -> TenantContext:
    return await harness.alert_rule_job(tenant, workflow_id, source_kind=source_kind)


def _wf(workflow_id: str) -> Target:
    return Target(ref=TargetRef(kind="workflow", id=workflow_id))


async def _allowed(
    harness: RealM01Harness,
    ctx: TenantContext,
    action: str,
    target: Target,
    operation: str | None = None,
) -> bool:
    token = CURRENT_OPERATION.set(operation) if operation is not None else None
    try:
        await harness.authorizer.authorize(ctx, action, target)
    except ApiError as refused:
        assert refused.code == "auth.forbidden", refused.code
        return False
    finally:
        if token is not None:
            CURRENT_OPERATION.reset(token)
    return True


@pytest.fixture
async def declared(harness: RealM01Harness) -> RealM01Harness:
    await harness.declare_actions(M08_ACTIONS)
    return harness


async def test_an_alert_rule_job_reaches_only_its_workflows_start_and_two_reads(
    declared: RealM01Harness,
) -> None:
    harness = declared
    job = await _alert_job(harness, "A", WF)
    assert await _allowed(harness, job, "workflow.run", _wf(WF))
    for operation in ("current_published", "get_frozen"):
        assert await _allowed(harness, job, "workflow.read", _wf(WF), operation), operation
    # Another workflow, a read outside those two operations, and every other action.
    assert not await _allowed(harness, job, "workflow.run", _wf(OTHER))
    assert not await _allowed(harness, job, "workflow.read", _wf(OTHER), "current_published")
    assert not await _allowed(harness, job, "workflow.read", _wf(WF))
    assert not await _allowed(harness, job, "workflow.read", _wf(WF), "list_versions")
    for spec in M08_ACTIONS:
        if spec.name not in ("workflow.run", "workflow.read"):
            assert not await _allowed(harness, job, spec.name, _wf(WF)), spec.name


async def test_workflow_run_is_bound_only(declared: RealM01Harness) -> None:
    """A plain job keeps ``workflow.read`` (``job_ok``) and is refused ``workflow.run``; a job
    bound to anything else is refused it too; and ``workflow.run`` is never shareable."""
    harness = declared
    plain = await _alert_job(harness, "A", None)
    assert await _allowed(harness, plain, "workflow.read", _wf(WF))  # control
    assert not await _allowed(harness, plain, "workflow.run", _wf(WF))
    firing = await _alert_job(harness, "A", WF, source_kind="webhook_firing")
    assert not await _allowed(harness, firing, "workflow.run", _wf(WF))
    [spec] = [s for s in M08_ACTIONS if s.name == "workflow.run"]
    assert (spec.job_ok, spec.shareable, spec.min_role) == (True, False, "admin")


def _scope(workflow_id: str, started_by: str) -> RunScope:
    return RunScope(
        version_ref=f"workflow:{workflow_id}:2",
        started_by=started_by,
        bound_connection_ids=frozenset(),
        providers=frozenset(),
        child_refs=frozenset(),
    )


async def test_an_alert_rule_job_records_only_its_workflows_run(harness: RealM01Harness) -> None:
    job = await _alert_job(harness, "A", WF)
    run_id = new_id("run")
    await harness.record_run_scope(job, run_id, _scope(WF, job.actor.id))  # control
    for scope, trigger in (
        (_scope(OTHER, job.actor.id), None),
        (_scope(WF, job.actor.id).model_copy(update={"version_ref": f"agent:{WF}:2"}), None),
        (_scope(WF, job.actor.id), new_id("trg")),
    ):
        with pytest.raises(ApiError) as refused:
            await harness.record_run_scope(job, new_id("run"), scope, trigger_id=trigger)
        assert refused.value.code == "auth.forbidden", scope.version_ref
    # A plain job is still refused outright.
    plain = await _alert_job(harness, "A", None)
    with pytest.raises(ApiError) as refused:
        await harness.record_run_scope(plain, new_id("run"), _scope(WF, plain.actor.id))
    assert refused.value.code == "auth.credential_kind_not_accepted"
