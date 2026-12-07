# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M8's internal listener: the five section 2 reads another service makes (oaf-api#510).

``/internal/m08/v1/...`` (ADR 0020). ``oaf-orchestrator`` calls ``get_frozen`` and
``get_test_snapshot`` to build a workflow run, ``current_published`` to resolve what a run is of,
and ``approval_view`` inside ``createPendingAction`` (R26). ``oaf-triggers`` calls
``current_published`` at each firing and ``trigger_nodes`` inside ``set_triggers_enabled_for``,
which is how a publish's trigger nodes become M11 triggers. In-process callers in ``oaf-api``
call the service directly and never cross this listener.

Implemented against the kernel's **declared** ``WorkflowsInternalV1``, so
``InternalListener.mount`` resolves each operation's request and response models, caller set,
credential kinds and ``mutating`` flag from the declaration. All five are reads: none is
deduplicated and none needs an idempotency key. None returns a secret: a frozen graph names
connections by id and never holds a credential.

**``get_test_snapshot``** reads a store that workflow tests (oaf-api#60) add. Until a store is
bound here every snapshot is one this caller cannot find, so the operation answers its one
declared refusal, ``workflow.snapshot_not_found``, after the declaration's caller and kind gates
have run. It is mounted now rather than left out because the kernel refuses to mount a contract
missing an operation, and a 404 on the path would read like a wrong address.
"""

from typing import Protocol

from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m01_identity import TargetRef, serving_confirmed_read
from oaf_kernel.contracts.m08_workflows import (
    ERROR_CODES,
    ApprovalViewRequest,
    ApprovalViewResponse,
    ClassifyChangeRequest,
    ClassifyChangeResponse,
    CurrentPublishedRequest,
    CurrentPublishedResponse,
    FrozenWorkflow,
    GetFrozenRequest,
    GetFrozenResponse,
    GetTestSnapshotRequest,
    GetTestSnapshotResponse,
    TriggerNodesRequest,
    TriggerNodesResponse,
    WorkflowsInternalV1,
)
from oaf_kernel.db.scope import current_tenant_context
from oaf_kernel.errors import ApiError
from oaf_kernel.internal.contract import contract_id

from oaf_api.internal_app import InternalListener
from oaf_api.m08_workflows.service import PostgresWorkflows

__all__ = ["WorkflowSnapshots", "WorkflowsInternal", "mount"]


class WorkflowSnapshots(Protocol):
    """The frozen draft a workflow test run executes (oaf-api#60 binds it)."""

    async def get_test_snapshot(self, ctx: TenantContext, snapshot_id: str) -> FrozenWorkflow: ...


class WorkflowsInternal:
    """``WorkflowsInternalV1`` over the workflows service this process already holds.

    A thin adapter, as M6's is: each operation is one call into ``PostgresWorkflows``, which
    makes the permission check (``workflow.read``; M1 decides a run's ``pinned_child`` scope and
    a job's ``job_ok``). The caller set and the credential kinds are the declaration's.
    """

    def __init__(
        self, workflows: PostgresWorkflows, snapshots: WorkflowSnapshots | None = None
    ) -> None:
        self._workflows = workflows
        self._snapshots = snapshots

    async def get_frozen(self, request: GetFrozenRequest) -> GetFrozenResponse:
        """A published version; under a run credential, a pinned child only (P4S-9)."""
        return GetFrozenResponse(
            frozen=await self._workflows.get_frozen(_calling_context(), request.ref)
        )

    async def get_test_snapshot(self, request: GetTestSnapshotRequest) -> GetTestSnapshotResponse:
        """The snapshot a test run executes; ``workflow.snapshot_not_found`` while no store is
        bound (the module docstring)."""
        ctx = _calling_context()
        if self._snapshots is None:
            raise ApiError(
                "workflow.snapshot_not_found", status=ERROR_CODES["workflow.snapshot_not_found"]
            )
        return GetTestSnapshotResponse(
            frozen=await self._snapshots.get_test_snapshot(ctx, request.snapshot_id)
        )

    async def classify_change(self, request: ClassifyChangeRequest) -> ClassifyChangeResponse:
        """M9's gate (OpenAgenticFramework#597): a proposed ``updateWorkflowDraft``'s changed
        elements, classified by M09's ``CHANGE_RISK``, and whether the workflow has ever been
        published. Writes nothing."""
        change = await self._workflows.classify_change(
            _calling_context(), request.workflow_id, request.operation_id, request.body
        )
        return ClassifyChangeResponse(change=change)

    async def approval_view(self, request: ApprovalViewRequest) -> ApprovalViewResponse:
        """R26: the content hash and diff of the draft at ``revision``, or
        ``pending_action.changed_since_approval``.

        Served inside ``serving_confirmed_read(request.operation_id, request.confirmed_target)``
        (oaf-kernel#228, oaf-api#533): M1 admits the assistant's ``run`` this ``workflow.read``
        only as the read the served operation names (``createPendingAction``), bound to the one
        target the ``assistant_change`` confirms. The two values are the call's own, set even when
        it sends neither, so a call that sends no operation or no target leaves M1 nothing to
        admit a run on and is refused; a person's ``session`` or ``api_key`` is decided as before.
        A confirmed target that is not a workflow, or not the workflow named, is refused here
        (``auth.forbidden``): the kind of the target decides which module renders the draft."""
        ctx = _calling_context()
        _refuse_unconfirmed(request.confirmed_target, "workflow", request.workflow_id)
        with serving_confirmed_read(request.operation_id, request.confirmed_target):
            view = await self._workflows.approval_view(
                ctx,
                request.workflow_id,
                request.revision,
                confirmed_operation_id=request.confirmed_operation_id,
                request_digest=request.request_digest,
            )
        # ``last_test`` (OpenAgenticFramework#628) is not sent over the listener yet: M9 parses
        # this answer with its own kernel pin, whose ``ApprovalView`` forbids an unknown field, so
        # sending it before oaf-orchestrator pins a kernel that has it would refuse every
        # assistant publish card. The publish card reads ``Workflow.last_test`` instead.
        return ApprovalViewResponse(view=view.model_copy(update={"last_test": None}))

    async def current_published(self, request: CurrentPublishedRequest) -> CurrentPublishedResponse:
        """The live version for entry points; ``workflow.not_published`` when draft or stopped."""
        return CurrentPublishedResponse(
            ref=await self._workflows.current_published(
                _calling_context(), request.workflow_id, operation_id=request.operation_id
            )
        )

    async def trigger_nodes(self, request: TriggerNodesRequest) -> TriggerNodesResponse:
        """A version's M11 trigger nodes, read inside ``set_triggers_enabled_for``."""
        return TriggerNodesResponse(
            nodes=await self._workflows.trigger_nodes(
                _calling_context(), request.ref, operation_id=request.operation_id
            )
        )


def _refuse_unconfirmed(confirmed: TargetRef | None, kind: str, target_id: str) -> None:
    """A confirmed target names the draft being rendered or nothing: one of the other kind, or
    another id than the one the request reads, is ``auth.forbidden`` before any read."""
    if confirmed is not None and (confirmed.kind != kind or confirmed.id != target_id):
        raise ApiError("auth.forbidden", status=403)


def _calling_context() -> TenantContext:
    """The context the adapter resolved for this call; every operation declares credential
    kinds, so it is always set in service. Unset fails closed, as M6's adapter does."""
    ctx = current_tenant_context.get()
    if ctx is None:  # pragma: no cover - the adapter binds this before a handler runs
        raise ApiError("platform.internal", status=500)
    return ctx


def mount(
    listener: InternalListener,
    *,
    workflows: PostgresWorkflows,
    snapshots: WorkflowSnapshots | None = None,
) -> None:
    """Serve ``WorkflowsInternalV1`` on an internal app's listener; the module and major come
    from ``contract_id``, so the served path space follows the declaration."""
    identity = contract_id(WorkflowsInternalV1)
    listener.mount(
        identity.module,
        identity.major,
        WorkflowsInternal(workflows, snapshots),
        WorkflowsInternalV1,
    )
