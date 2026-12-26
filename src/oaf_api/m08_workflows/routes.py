# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M8's public routes (contract M08 section 3, the draft side). Paths, methods and operationIds
are that table's; nothing here invents one.

**No request names a tenant.** Every handler acts in the tenant the resolver derived from the
credential; ``{workflow_id}`` names an object inside it, so M8 adds no entry to the contracts
README's tenant-naming allowlist.

**The ETag is the draft revision, the lock and the latest test** (``"<revision>-<lock>-<test>"``):
``getWorkflow`` answers a 304 for a matching ``If-None-Match`` -- the viewers' 2-3 s poll (ADR
0008 point 3; no event for a draft save), which must also see the lock change hands, renew or
lapse, since that is what tells a viewer whether they may edit. ``<lock>`` is ``0`` with no lock,
else a digest of the holder and the expiry. ``<test>`` is ``0`` with no ``last_test``, else a
digest of its run and outcome: a test ending moves neither the revision nor the lock, and a 304
then kept the body read before it, so the publish card said there was no passing test of a draft
whose test had passed (OpenAgenticFramework#779). ``updateWorkflowDraft`` requires ``If-Match``
and reads only the revision from it (a tag sent back whole, or a bare revision), refusing a
stale, missing or unparsable one with ``workflow.stale_draft`` (412); a lock change never makes a
write stale.

``publishWorkflow`` and ``stopWorkflow`` (oaf-api#58) answer section 3's codes in its check order;
publish requires ``If-Match`` as a draft write does.

The sample and expression routes (oaf-api#59) are ``samples_router`` and ``expressions_router``:
``pinSampleData``, ``listSampleData``, ``unpinSampleData``, ``previewExpression`` and
``checkExpression``. ``previewExpression``'s body takes a reference and **no field that accepts item
data** (``preview.PreviewExpressionRequest``). The test routes are phase 4 Task 7b's.
"""

import hashlib
import re
from typing import Annotated

from fastapi import APIRouter, Depends, Header, Path, Query, Request, Response
from oaf_kernel.context import TenantContext, current_context
from oaf_kernel.contracts.m08_workflows import (
    FrozenWorkflow,
    WorkflowTriggersRequest,
    WorkflowTriggersState,
)
from oaf_kernel.pagination import PageParams, page_params
from oaf_kernel.workflows.recipes import DEFAULT_LIMIT as DEFAULT_RECIPE_LIMIT
from oaf_kernel.workflows.recipes import MAX_LIMIT as MAX_RECIPE_LIMIT
from oaf_kernel.workflows.recipes import MAX_QUERY_LENGTH as MAX_RECIPE_QUERY
from oaf_kernel.workflows.recipes import RecipeSearch
from pydantic import Field

from oaf_api.m06_agents.types import MemoryKey, WorkflowMemory
from oaf_api.m08_workflows.migrate import WorkflowMigrations
from oaf_api.m08_workflows.preview import (
    CheckExpressionRequest,
    ExpressionCheck,
    ExpressionPreview,
    ExpressionPreviews,
    PreviewExpressionRequest,
)
from oaf_api.m08_workflows.samples import WorkflowSamples
from oaf_api.m08_workflows.service import PostgresWorkflows
from oaf_api.m08_workflows.types import (
    NODE_ID,
    CopyWorkflowRequest,
    CreateWorkflowRequest,
    Lock,
    MigrateWorkflowGenerationRequest,
    NodeKindPage,
    PinnedSample,
    PinnedSamplePage,
    PinSampleRequest,
    PublishWorkflowRequest,
    RollbackWorkflowRequest,
    StopWorkflowRequest,
    Workflow,
    WorkflowDraftChange,
    WorkflowNewerVersions,
    WorkflowPage,
    WorkflowVersion,
    WorkflowVersionPage,
)
from oaf_api.m12_outside_doors.gateway import ApiGateway

__all__ = ["expressions_router", "install_workflows", "samples_router", "workflows_router"]

Ctx = Annotated[TenantContext, Depends(current_context)]
Params = Annotated[PageParams, Depends(page_params)]
WorkflowIdPath = Annotated[str, Field(max_length=80)]
SampleIdPath = Annotated[str, Field(max_length=80)]
SnapshotIdPath = Annotated[str, Field(max_length=80)]

# An entity tag as HTTP writes one, optionally weak; the revision, then the lock part and the test
# part. A bare revision, or a tag with the lock part only (from before OpenAgenticFramework#779), is
# accepted on a write too. ``*`` is not "any revision" (M6's reason).
_TAG = re.compile(r'^(?:W/)?"?(\d{1,19})(?:-([0-9a-f]{1,16})){0,2}"?$')


def _lock_part(workflow: Workflow) -> str:
    if workflow.lock is None:
        return "0"
    seen = f"{workflow.lock.holder}|{workflow.lock.expires_at.isoformat()}"
    return hashlib.sha256(seen.encode()).hexdigest()[:16]


def _test_part(workflow: Workflow) -> str:
    """What the ETag carries of ``last_test`` (OpenAgenticFramework#779): ``0`` with none, else a
    digest of its run and outcome, so a test that ends, or a newer one, makes a poll answer 200."""
    last = workflow.last_test
    if last is None:
        return "0"
    seen = f"{last.run_id}|{last.outcome}|{last.finished_at.isoformat()}"
    return hashlib.sha256(seen.encode()).hexdigest()[:16]


def _etag(workflow: Workflow) -> str:
    return f'"{workflow.revision}-{_lock_part(workflow)}-{_test_part(workflow)}"'


def _revision(value: str | None) -> int | None:
    """The revision inside an ``If-Match``, or ``None`` (absent or unparsable: refused as stale)."""
    if value is None:
        return None
    found = _TAG.match(value.strip())
    return int(found.group(1)) if found is not None else None


def _unchanged(value: str | None, workflow: Workflow) -> bool:
    """``If-None-Match`` names exactly this revision, this lock **and** this latest test."""
    if value is None:
        return False
    tag = value.strip()
    return (tag[2:] if tag.startswith("W/") else tag) == _etag(workflow)


_ETAG_HEADER: dict[str, object] = {
    "description": "The draft revision, the edit lock and the latest test. Send it back as "
    "`If-Match` on a write (only its revision is compared there).",
    "schema": {"type": "string"},
}
_TAGGED: dict[int | str, dict[str, object]] = {200: {"headers": {"ETag": _ETAG_HEADER}}}
_TAGGED_201: dict[int | str, dict[str, object]] = {201: {"headers": {"ETag": _ETAG_HEADER}}}
_TAGGED_OR_304: dict[int | str, dict[str, object]] = {
    200: {"headers": {"ETag": _ETAG_HEADER}},
    304: {
        "description": "The workflow has not changed since the revision in `If-None-Match`.",
        "headers": {"ETag": _ETAG_HEADER},
    },
}


def workflows_router(
    workflows: PostgresWorkflows, migrations: WorkflowMigrations | None = None
) -> APIRouter:
    """M8's draft-side routes, mounted under ``/v1``."""
    router = APIRouter(tags=["workflows"])

    @router.get("/node-kinds", operation_id="listNodeKinds", response_model=NodeKindPage)
    async def list_node_kinds(
        ctx: Ctx,
        params: Params,
        group: Annotated[
            str | None, Query(pattern="^(trigger|agent|logic|data|tool|human|output)$")
        ] = None,
    ) -> NodeKindPage:
        """The installed node-kind catalogue, every version, with each kind's settings schema."""
        return await workflows.list_node_kinds(ctx, group, params)

    @router.get("/recipes", operation_id="listRecipes", response_model=RecipeSearch)
    async def list_recipes(
        ctx: Ctx,
        q: Annotated[str, Query(min_length=1, max_length=MAX_RECIPE_QUERY)],
        limit: Annotated[int, Query(ge=1, le=MAX_RECIPE_LIMIT)] = DEFAULT_RECIPE_LIMIT,
    ) -> RecipeSearch:
        """Recipes for a task in plain words: which node kinds and tools to combine, the steps in
        order, the limits and a minimal example, best first; ``index`` lists every recipe
        (OpenAgenticFramework#743)."""
        return await workflows.list_recipes(ctx, q, limit)

    @router.get("/workflows", operation_id="listWorkflows", response_model=WorkflowPage)
    async def list_workflows(
        ctx: Ctx,
        params: Params,
        state: Annotated[str | None, Query(pattern="^(draft|published)$")] = None,
        q: Annotated[str | None, Query(max_length=120)] = None,
    ) -> WorkflowPage:
        workflows.pending_moves.soon(ctx)
        return await workflows.list_workflows(ctx, state, q, params)

    @router.post(
        "/workflows",
        operation_id="createWorkflow",
        status_code=201,
        response_model=Workflow,
        responses=_TAGGED_201,
    )
    async def create_workflow(
        ctx: Ctx, body: CreateWorkflowRequest, response: Response
    ) -> Workflow:
        """201 with the new draft, whose edit lock the caller holds. Graph problems come back in
        ``problems`` and the save is kept."""
        workflow = await workflows.create_workflow(
            ctx,
            body.name,
            description=body.description,
            graph=body.graph,
            settings=body.settings,
        )
        response.headers["ETag"] = _etag(workflow)
        return workflow

    @router.get(
        "/workflows/{workflow_id}",
        operation_id="getWorkflow",
        response_model=Workflow,
        responses=_TAGGED_OR_304,
    )
    async def get_workflow(
        ctx: Ctx,
        workflow_id: WorkflowIdPath,
        response: Response,
        if_none_match: Annotated[str | None, Header()] = None,
    ) -> Workflow | Response:
        """The workflow with its lock holder, its problems and the ETag; a 304 with the ETag and
        no body when ``If-None-Match`` names the current revision."""
        workflows.pending_moves.soon(ctx)
        workflow = await workflows.get_workflow(ctx, workflow_id)
        tag = _etag(workflow)
        if _unchanged(if_none_match, workflow):
            return Response(status_code=304, headers={"ETag": tag})
        response.headers["ETag"] = tag
        return workflow

    @router.patch(
        "/workflows/{workflow_id}",
        operation_id="updateWorkflowDraft",
        response_model=Workflow,
        responses=_TAGGED,
    )
    async def update_workflow_draft(
        ctx: Ctx,
        workflow_id: WorkflowIdPath,
        body: WorkflowDraftChange,
        request: Request,
        response: Response,
        if_match: Annotated[str | None, Header()] = None,
        idempotency_key: Annotated[str | None, Header(max_length=200)] = None,
    ) -> Workflow:
        """A given field replaces that field whole. Graph problems come back in ``problems`` and
        the save is kept. A published workflow's draft is the draft of its next version. The
        assistant's write sends its ledger key as ``Idempotency-Key``: a risky change of a
        workflow that has ever been published is admitted only with a person's approval of
        exactly it."""
        sent = await request.json()
        workflow = await workflows.update_workflow_draft(
            ctx,
            workflow_id,
            _revision(if_match),
            body,
            body=sent if isinstance(sent, dict) else None,
            ledger_key=idempotency_key,
        )
        response.headers["ETag"] = _etag(workflow)
        return workflow

    @router.delete("/workflows/{workflow_id}", operation_id="deleteWorkflow", status_code=204)
    async def delete_workflow(ctx: Ctx, workflow_id: WorkflowIdPath) -> Response:
        """``workflow.referenced`` (details: referrers) while published work pins a version."""
        await workflows.delete_workflow(ctx, workflow_id)
        return Response(status_code=204)

    @router.get(
        "/workflows/{workflow_id}/memory",
        operation_id="listWorkflowMemory",
        response_model=WorkflowMemory,
    )
    async def list_workflow_memory(ctx: Ctx, workflow_id: WorkflowIdPath) -> WorkflowMemory:
        """Everything a workflow remembers between its runs, newest first."""
        return await workflows.list_workflow_memory(ctx, workflow_id)

    @router.delete(
        "/workflows/{workflow_id}/memory", operation_id="clearWorkflowMemory", status_code=204
    )
    async def clear_workflow_memory(
        ctx: Ctx,
        workflow_id: WorkflowIdPath,
        key: Annotated[MemoryKey | None, Query()] = None,
    ) -> Response:
        """Make a workflow forget one key, or everything when no key is given."""
        await workflows.clear_workflow_memory(ctx, workflow_id, key)
        return Response(status_code=204)

    @router.post(
        "/workflows/{workflow_id}/copy",
        operation_id="copyWorkflow",
        status_code=201,
        response_model=Workflow,
        responses=_TAGGED_201,
    )
    async def copy_workflow(
        ctx: Ctx, workflow_id: WorkflowIdPath, body: CopyWorkflowRequest, response: Response
    ) -> Workflow:
        """A new draft of the caller's, from the draft or the published version; the original is
        untouched."""
        workflow = await workflows.copy_workflow(ctx, workflow_id, body.name)
        response.headers["ETag"] = _etag(workflow)
        return workflow

    @router.post(
        "/workflows/{workflow_id}/publish",
        operation_id="publishWorkflow",
        status_code=201,
        response_model=WorkflowVersion,
    )
    async def publish_workflow(
        ctx: Ctx,
        workflow_id: WorkflowIdPath,
        body: PublishWorkflowRequest,
        if_match: Annotated[str | None, Header()] = None,
    ) -> WorkflowVersion:
        """201 with the new immutable version. Refusals in section 3's check order, each writing
        nothing; from the meta assistant only with an approved action, used last. When M11
        refuses after the commit, the answer is its error with ``version`` and
        ``triggers_inactive`` in the details."""
        override = body.override_failing_tests
        return await workflows.publish_workflow(
            ctx,
            workflow_id,
            _revision(if_match),
            override_reason=None if override is None else override.reason,
            approved_action_id=body.approved_action_id,
        )

    if migrations is not None:

        @router.post(
            "/workflows/{workflow_id}/versions/{version}/migrate",
            operation_id="migrateWorkflowGeneration",
            status_code=201,
            response_model=WorkflowVersion,
        )
        async def migrate_workflow_generation(
            ctx: Ctx,
            workflow_id: WorkflowIdPath,
            version: Annotated[int, Path(ge=1)],
            if_match: Annotated[str | None, Header()] = None,
            body: MigrateWorkflowGenerationRequest | None = None,
        ) -> WorkflowVersion:
            """A new version made from published version ``version``, frozen against a newer
            release generation (the current one by default), all or nothing
            (OpenAgenticFramework#35). The old version keeps running. A refusal for missing
            pieces is ``workflow.migration_refused`` naming each."""
            override = None if body is None else body.override_failing_tests
            return await migrations.migrate(
                ctx,
                workflow_id,
                version,
                _revision(if_match),
                target_generation=None if body is None else body.target_generation,
                override_reason=None if override is None else override.reason,
            )

    @router.post(
        "/workflows/{workflow_id}/stop",
        operation_id="stopWorkflow",
        response_model=Workflow,
        responses=_TAGGED,
    )
    async def stop_workflow(
        ctx: Ctx, workflow_id: WorkflowIdPath, body: StopWorkflowRequest, response: Response
    ) -> Workflow:
        """The workflow is a draft again; its versions are kept. ``cancel_running`` also cancels
        its queued, running and waiting runs."""
        workflow = await workflows.stop_workflow(
            ctx, workflow_id, cancel_running=body.cancel_running
        )
        response.headers["ETag"] = _etag(workflow)
        return workflow

    @router.post(
        "/workflows/{workflow_id}/triggers/start",
        operation_id="startWorkflowTriggers",
        response_model=WorkflowTriggersState,
    )
    async def start_workflow_triggers(
        ctx: Ctx, workflow_id: WorkflowIdPath, body: WorkflowTriggersRequest
    ) -> WorkflowTriggersState:
        """Turn on every trigger of the live version, which ``version`` must name; nothing is
        published. From the meta assistant only with an approved action, used once."""
        return await workflows.set_workflow_triggers(
            ctx,
            workflow_id,
            enabled=True,
            version=body.version,
            approved_action_id=body.approved_action_id,
        )

    @router.post(
        "/workflows/{workflow_id}/triggers/stop",
        operation_id="stopWorkflowTriggers",
        response_model=WorkflowTriggersState,
    )
    async def stop_workflow_triggers(
        ctx: Ctx, workflow_id: WorkflowIdPath, body: WorkflowTriggersRequest
    ) -> WorkflowTriggersState:
        """Turn off every trigger of the live version, which ``version`` must name; the workflow
        stays published. From the meta assistant only with an approved action, used once."""
        return await workflows.set_workflow_triggers(
            ctx,
            workflow_id,
            enabled=False,
            version=body.version,
            approved_action_id=body.approved_action_id,
        )

    @router.post(
        "/workflows/{workflow_id}/rollback",
        operation_id="rollbackWorkflow",
        response_model=Workflow,
        responses=_TAGGED,
    )
    async def rollback_workflow(
        ctx: Ctx, workflow_id: WorkflowIdPath, body: RollbackWorkflowRequest, response: Response
    ) -> Workflow:
        """Make a retained version live again; the draft is untouched. Naming the live version
        changes nothing and reconnects its triggers."""
        workflow = await workflows.rollback_workflow(ctx, workflow_id, body.version)
        response.headers["ETag"] = _etag(workflow)
        return workflow

    @router.get(
        "/workflows/{workflow_id}/newer-versions",
        operation_id="getWorkflowNewerVersions",
        response_model=WorkflowNewerVersions,
    )
    async def get_workflow_newer_versions(
        ctx: Ctx, workflow_id: WorkflowIdPath
    ) -> WorkflowNewerVersions:
        """Newer agents, workflows, tools and node kinds than the pins; offered, never applied."""
        return await workflows.newer_versions_of(ctx, workflow_id)

    @router.get(
        "/workflows/{workflow_id}/versions",
        operation_id="listWorkflowVersions",
        response_model=WorkflowVersionPage,
    )
    async def list_workflow_versions(
        ctx: Ctx, workflow_id: WorkflowIdPath, params: Params
    ) -> WorkflowVersionPage:
        return await workflows.list_versions(ctx, workflow_id, params)

    @router.get(
        "/workflows/{workflow_id}/versions/{version}",
        operation_id="getWorkflowVersion",
        response_model=WorkflowVersion,
    )
    async def get_workflow_version(
        ctx: Ctx,
        workflow_id: WorkflowIdPath,
        version: Annotated[int, Path(ge=1, le=2_147_483_647)],
    ) -> WorkflowVersion:
        return await workflows.get_version(ctx, workflow_id, version)

    @router.get(
        "/workflows/{workflow_id}/test-snapshots/{snapshot_id}",
        operation_id="getWorkflowTestSnapshot",
        response_model=FrozenWorkflow,
    )
    async def get_workflow_test_snapshot(
        ctx: Ctx, workflow_id: WorkflowIdPath, snapshot_id: SnapshotIdPath
    ) -> FrozenWorkflow:
        """The frozen draft a test run executed (``run.definition.test_snapshot_id``), read-only;
        ``workflow.snapshot_not_found`` for anything the caller cannot read."""
        return await workflows.read_test_snapshot(ctx, workflow_id, snapshot_id)

    @router.post(
        "/workflows/{workflow_id}/lock", operation_id="acquireWorkflowLock", response_model=Lock
    )
    async def acquire_workflow_lock(ctx: Ctx, workflow_id: WorkflowIdPath) -> Lock:
        """A 120 s lease; ``workflow.locked`` (details: holder) while someone else holds it."""
        return await workflows.acquire_lock(ctx, workflow_id)

    @router.put(
        "/workflows/{workflow_id}/lock", operation_id="renewWorkflowLock", response_model=Lock
    )
    async def renew_workflow_lock(ctx: Ctx, workflow_id: WorkflowIdPath) -> Lock:
        """The holder renews every 30 s; a lease that ran out is ``workflow.lock_not_held``."""
        return await workflows.renew_lock(ctx, workflow_id)

    @router.delete(
        "/workflows/{workflow_id}/lock", operation_id="releaseWorkflowLock", status_code=204
    )
    async def release_workflow_lock(ctx: Ctx, workflow_id: WorkflowIdPath) -> Response:
        await workflows.release_lock(ctx, workflow_id)
        return Response(status_code=204)

    @router.post(
        "/workflows/{workflow_id}/lock/takeover",
        operation_id="takeOverWorkflowLock",
        response_model=Lock,
    )
    async def take_over_workflow_lock(ctx: Ctx, workflow_id: WorkflowIdPath) -> Lock:
        """A tenant admin takes the lock whoever holds it; audited."""
        return await workflows.take_over_lock(ctx, workflow_id)

    return router


def samples_router(samples: WorkflowSamples) -> APIRouter:
    """M8's pinned-sample routes (section 3, *Pinned samples*), mounted under ``/v1``."""
    router = APIRouter(tags=["workflows"])

    @router.post(
        "/workflows/{workflow_id}/samples",
        operation_id="pinSampleData",
        status_code=201,
        response_model=PinnedSample,
    )
    async def pin_sample_data(
        ctx: Ctx, workflow_id: WorkflowIdPath, body: PinSampleRequest
    ) -> PinnedSample:
        """201 with the sample: a node's output items from a past run of this workflow, read from
        M9 under the caller's credential. Over the run's item-reference threshold the items are
        stored as an M18 file (owner kind ``workflow``) and ``items`` is ``null``. A summary-only
        run gives none (``workflow.run_data_not_kept``)."""
        return await samples.pin_sample(ctx, workflow_id, body.run_id, body.node_id)

    @router.get(
        "/workflows/{workflow_id}/samples",
        operation_id="listSampleData",
        response_model=PinnedSamplePage,
    )
    async def list_sample_data(
        ctx: Ctx,
        workflow_id: WorkflowIdPath,
        params: Params,
        node_id: Annotated[str | None, Query(pattern=NODE_ID)] = None,
    ) -> PinnedSamplePage:
        """The workflow's pinned samples, newest first, optionally one node's."""
        return await samples.list_samples(ctx, workflow_id, node_id, params)

    @router.delete(
        "/workflows/{workflow_id}/samples/{sample_id}",
        operation_id="unpinSampleData",
        status_code=204,
    )
    async def unpin_sample_data(
        ctx: Ctx, workflow_id: WorkflowIdPath, sample_id: SampleIdPath
    ) -> Response:
        await samples.unpin_sample(ctx, workflow_id, sample_id)
        return Response(status_code=204)

    return router


def expressions_router(previews: ExpressionPreviews) -> APIRouter:
    """M8's expression routes (section 3, *Expressions*), mounted under ``/v1``."""
    router = APIRouter(tags=["workflows"])

    @router.post(
        "/expressions/preview",
        operation_id="previewExpression",
        response_model=ExpressionPreview,
        responses={429: {"headers": {"Retry-After": {"schema": {"type": "integer"}}}}},
    )
    async def preview_expression(ctx: Ctx, body: PreviewExpressionRequest) -> ExpressionPreview:
        """Evaluate an expression against **one referenced item** (or a node's items for
        ``scope: "items"``): a run's node and item index, or a pinned sample and item index. No
        field accepts item data. Same library and bounds as the orchestrator; the result is at
        most 64 KiB; 60 per minute per user and 600 per minute per tenant
        (``expression.preview_rate_limited`` with ``Retry-After``). A run the caller may not see
        answers exactly as an unknown one."""
        return await previews.preview(ctx, body)

    @router.post(
        "/expressions/check", operation_id="checkExpression", response_model=ExpressionCheck
    )
    async def check_expression(ctx: Ctx, body: CheckExpressionRequest) -> ExpressionCheck:
        """Parse and check an expression, never evaluate it: against ``scope_shape``, a pinned
        sample's item shape or a run node's item shape, or (with none) parse only. Each problem
        carries its position."""
        return await previews.check(ctx, body)

    return router


def install_workflows(
    gateway: ApiGateway,
    workflows: PostgresWorkflows,
    samples: WorkflowSamples | None = None,
    previews: ExpressionPreviews | None = None,
    migrations: WorkflowMigrations | None = None,
) -> None:
    """Serve M8's routes through ``gateway``, which supplies the version prefix and the gate."""
    gateway.mount("m08_workflows", workflows_router(workflows, migrations))
    if samples is not None:
        gateway.mount("m08_workflows", samples_router(samples))
    if previews is not None:
        gateway.mount("m08_workflows", expressions_router(previews))
