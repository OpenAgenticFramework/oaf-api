# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M8's pinned samples (contract M08 section 3, *Pinned samples*; oaf-api#59).

A pinned sample is one node's output items from one past run of the workflow, copied into
``m08_workflows.pinned_samples`` so the mapping panel and ``checkExpression`` have a shape to check
against after the run's own data has gone. ``pinSampleData`` takes a **reference** (run, node) and
reads the items from M9 (``get_run``, ``get_step_items``) under the caller's credential, so a
caller pins only what M9 lets them see.

**Refusals, in order.** The credential kind (``session``, ``api_key``); ``workflow.edit`` on the
workflow (a workflow the caller may not read is ``workflow.not_found``); the run, which must be one
M9 shows the caller **and** a run of this workflow (anything else is ``run.not_found``, worded the
same whether the run is unknown, another tenant's, hidden from the caller or another workflow's,
so the answer is no oracle); a summary-only run is ``workflow.run_data_not_kept`` (P4S-14), as is
M9's own ``run.data_not_kept``; a node that produced nothing is M9's ``run.step_not_found``.

**Large samples.** Items whose JSON Lines form is over the run's item-reference threshold (M9's
``item_reference_threshold_mb``, default 10 MB, P4S-17) are stored through ``M18.store_file`` with
owner kind ``workflow`` and the row keeps the file id instead of the items. Reading them back
(``load_sample``) streams the file through ``M18.open_file`` under the caller's credential; M18
checks ``workflow.read`` on the owner again.

**The source run's scope is kept with the sample** (``source_run_scope``: its id, workflow version,
``started_at`` and trigger reference). Preview evaluates against ``run.started_at`` of the source
run (section 3), and a sample outlives its run's retention: reading the run back from M9 for every
preview would make a sample unusable the day its run is swept. The source run's ``input`` is kept
for the same reason (``source_run_input``): ``createWorkflowTestFromSample`` makes it the test's
input (oaf-api#520).

Samples are not events (section 4 lists none) and are audited by ids and counts, never by items.
"""

import json
import logging
import uuid
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol

from oaf_kernel.audit import AuditEntry
from oaf_kernel.context import CredentialKind, TenantContext
from oaf_kernel.contracts.m01_identity import CURRENT_OPERATION, Target, TargetRef
from oaf_kernel.contracts.m08_workflows import (
    ERROR_CODES,
    RunScope,
    ScopeShape,
    WorkflowGraph,
    WorkflowSettings,
)
from oaf_kernel.contracts.m09_orchestrator import (
    BYTES_PER_MB,
    STEP_ITEMS_ON_BEHALF_OF_OPERATION,
    Item,
    Run,
    RunSettings,
)
from oaf_kernel.contracts.m18_files import FileMeta, OwnerRef
from oaf_kernel.db import scoped_transaction
from oaf_kernel.errors import ApiError
from oaf_kernel.ids import from_uuid, to_uuid
from oaf_kernel.pagination import PageParams, decode_cursor, encode_cursor
from oaf_kernel.workflows.node_kinds import CATALOGUE_V1
from oaf_kernel.workflows.shapes import draft_scope_shapes
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from oaf_api.m08_workflows.types import PinnedSample, PinnedSamplePage

__all__ = [
    "KINDS",
    "BoundStepItems",
    "LoadedSample",
    "RunData",
    "SampleFiles",
    "WorkflowSamples",
    "kept_items",
    "visible_run",
]

logger = logging.getLogger(__name__)

SCHEMA = "m08_workflows"
READ = "workflow.read"
EDIT = "workflow.edit"
RESOURCE_KIND = "workflow"
SAMPLE_PREFIX = "smp"
#: The name and type of a sample stored as a file: JSON Lines, one item per line.
FILE_CONTENT_TYPE = "application/x-ndjson"

_PUBLIC: frozenset[CredentialKind] = frozenset({"session", "api_key"})
#: Section 3's Kinds column for the three sample operations.
KINDS: dict[str, frozenset[CredentialKind]] = {
    "pin_sample": _PUBLIC,
    "list_samples": _PUBLIC,
    "unpin_sample": _PUBLIC,
}

_COLUMNS = (
    "id, workflow_id, node_id, source_run_id, item_count, items, file_id, created_by, created_at"
)


class RunData(Protocol):
    """What M8 reads of M9 for samples and preview (contract M08 *Depends on*)."""

    async def get_run(self, ctx: TenantContext, run_id: str) -> Run: ...

    async def get_step_items(
        self, ctx: TenantContext, run_id: str, node_id: str, item_index: int | None
    ) -> list[Item]: ...

    async def get_run_settings(self, ctx: TenantContext) -> RunSettings: ...


class SampleFiles(Protocol):
    """What M8 calls of M18 for a sample over the item-reference threshold."""

    async def store_file(
        self,
        ctx: TenantContext,
        owner: OwnerRef,
        name: str,
        content_type: str,
        data: AsyncIterator[bytes],
    ) -> FileMeta: ...

    def open_file(
        self, ctx: TenantContext, file_id: str, byte_range: tuple[int, int] | None
    ) -> AsyncIterator[bytes]: ...

    async def delete_file(self, ctx: TenantContext, file_id: str) -> None: ...


class SampleAudit(Protocol):
    """``M13.record_audit``."""

    async def record_audit(self, ctx: TenantContext, entry: AuditEntry) -> None: ...


class Authorizes(Protocol):
    """``M01.authorize``."""

    async def authorize(
        self, ctx: TenantContext, action: str, target: Target | None = None
    ) -> None: ...


@dataclass(frozen=True)
class LoadedSample:
    """A sample as preview, check and ``createWorkflowTestFromSample`` read it: its workflow,
    node, items, source run scope and source run input (``None`` for a sample pinned before the
    input was kept, ``0004_sample_run_input``)."""

    id: str
    workflow_id: str
    node_id: str
    items: list[dict[str, Any]]
    run: RunScope
    input: dict[str, Any] | None = None


def _error(code: str, **details: Any) -> ApiError:
    return ApiError(code, status=ERROR_CODES.get(code, 404), details=details or None)


def _unavailable(what: str) -> ApiError:
    logger.error("workflow samples refused: %s is not bound in this process", what)
    return ApiError("platform.unavailable", status=503)


def _json(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def _target(workflow_id: str) -> Target:
    return Target(ref=TargetRef(kind=RESOURCE_KIND, id=workflow_id))


def _row_id(value: str, prefix: str, missing: str) -> uuid.UUID:
    try:
        return to_uuid(value, prefix)
    except ApiError:
        raise _error(missing) from None


async def visible_run(runs: RunData, ctx: TenantContext, run_id: str) -> Run:
    """``M09.get_run``, with every way of not seeing a run answered as one ``run.not_found``.

    M9 answers ``run.not_found`` for an unknown run and another tenant's, and may answer
    ``auth.forbidden`` for a run of this tenant the caller may not see. Both become the same
    error, built here with no details, so the body cannot tell them apart (ADR 0003 point 10)."""
    try:
        return await runs.get_run(ctx, run_id)
    except ApiError as exc:
        if exc.code in ("run.not_found", "auth.forbidden"):
            raise _error("run.not_found") from None
        raise


#: The one operation an on-behalf-of run may read step items while serving
#: (OpenAgenticFramework#370, M09 amendment 2026-11-19), as the kernel names it (oaf-kernel#241).
STEP_ITEMS_OPERATION = STEP_ITEMS_ON_BEHALF_OF_OPERATION


class BoundStepItems:
    """M9's ``get_step_items`` for the assistant's run, held to OpenAgenticFramework#370.

    An on-behalf-of ``run`` reads a run's items only while ``previewExpression`` is served, and
    only for a run whose workflow is in its ``run_workflows`` binding. This wrapper asks M1 for
    the bound ``workflow.read`` on the run's workflow itself, under the same credential, rather
    than trusting that M8 checked it first, so a caller that skipped M8's check is still refused
    (``auth.forbidden``). Every other credential, and ``get_run`` and ``get_run_settings``, pass
    through unchanged. M9 decides the same again behind its own listener."""

    def __init__(self, runs: RunData, authorizer: Authorizes) -> None:
        self._runs = runs
        self._authorizer = authorizer

    async def get_run(self, ctx: TenantContext, run_id: str) -> Run:
        return await self._runs.get_run(ctx, run_id)

    async def get_run_settings(self, ctx: TenantContext) -> RunSettings:
        return await self._runs.get_run_settings(ctx)

    async def get_step_items(
        self, ctx: TenantContext, run_id: str, node_id: str, item_index: int | None
    ) -> list[Item]:
        if ctx.credential == "run":
            if CURRENT_OPERATION.get() != STEP_ITEMS_OPERATION:
                raise ApiError("auth.forbidden", status=403)
            run = await self._runs.get_run(ctx, run_id)
            if run.definition.kind != "workflow":
                raise ApiError("auth.forbidden", status=403)
            target = Target(ref=TargetRef(kind=RESOURCE_KIND, id=run.definition.id))
            await self._authorizer.authorize(ctx, READ, target)
        return await self._runs.get_step_items(ctx, run_id, node_id, item_index)


def workflow_of(run: Run) -> str:
    """The workflow a run ran, or ``run.not_found`` for a run of anything else: samples and
    preview read a workflow node's items, and only a workflow run has them."""
    if run.definition.kind != "workflow":
        raise _error("run.not_found")
    return run.definition.id


def run_scope(run: Run) -> RunScope:
    """The ``run`` variable an expression sees for this run (expression time is
    ``run.started_at``; there is no ``now()``)."""
    if run.started_at is None:
        # A run that never started produced no node output.
        raise _error("run.step_not_found")
    return RunScope(
        id=run.id,
        workflow_version=run.definition.version,
        started_at=run.started_at,
        trigger=None if run.trigger is None else dict(run.trigger),
    )


async def kept_items(
    runs: RunData, ctx: TenantContext, run: Run, node_id: str, item_index: int | None
) -> list[Item]:
    """A node's items from a run that kept its data. A summary-only run gives none (P4S-14):
    refused before M9 is asked, and M9's own ``run.data_not_kept`` is worded as section 3's."""
    if run.summary_only or not run.data_kept:
        raise _error("workflow.run_data_not_kept")
    try:
        return await runs.get_step_items(ctx, run.id, node_id, item_index)
    except ApiError as exc:
        if exc.code == "run.data_not_kept":
            raise _error("workflow.run_data_not_kept") from None
        if exc.code in ("run.not_found", "auth.forbidden"):
            raise _error("run.not_found") from None
        raise


def _jsonl(items: list[Item]) -> bytes:
    return b"".join(_json(item).encode() + b"\n" for item in items)


class WorkflowSamples:
    """``pinSampleData``, ``listSampleData`` and ``unpinSampleData`` over ``pinned_samples``, and
    ``load_sample`` for preview and check."""

    def __init__(
        self,
        engine: AsyncEngine,
        audit: SampleAudit,
        authorizer: Authorizes,
        *,
        runs: RunData | None = None,
        files: SampleFiles | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._engine = engine
        self._audit = audit
        self._authorizer = authorizer
        self._runs = runs
        self._files = files
        self._clock = clock or (lambda: datetime.now(UTC))

    # --- plumbing ---------------------------------------------------------------------------

    @staticmethod
    def _admit(operation: str, ctx: TenantContext) -> None:
        if ctx.credential not in KINDS[operation]:
            raise ApiError("auth.credential_kind_not_accepted", status=403)

    @property
    def runs(self) -> RunData:
        if self._runs is None:
            raise _unavailable("M09")
        return self._runs

    @property
    def files(self) -> SampleFiles:
        if self._files is None:
            raise _unavailable("M18")
        return self._files

    async def _may(self, ctx: TenantContext, action: str, workflow_id: str, missing: str) -> None:
        """``action`` on this workflow. A caller who may not even read it gets ``missing``, so a
        refusal tells a stranger nothing; one who may read it but not ``action`` gets
        ``auth.forbidden``."""
        try:
            await self._authorizer.authorize(ctx, action, _target(workflow_id))
        except ApiError as exc:
            if exc.code != "auth.forbidden":
                raise
            if action != READ:
                try:
                    await self._authorizer.authorize(ctx, READ, _target(workflow_id))
                except ApiError as inner:
                    if inner.code == "auth.forbidden":
                        raise _error(missing) from None
                    raise
                raise
            raise _error(missing) from None

    async def _record(self, ctx: TenantContext, action: str, workflow_id: str, after: Any) -> None:
        await self._audit.record_audit(
            ctx,
            AuditEntry(
                tenant_id=ctx.tenant_id,
                actor=ctx.actor,
                source=ctx.source,
                action=action,
                target_kind=RESOURCE_KIND,
                target_id=workflow_id,
                before=None,
                after=after,
                at=self._clock(),
                request_id=ctx.request_id,
            ),
        )

    @staticmethod
    def _sample(row: Any) -> PinnedSample:
        return PinnedSample(
            id=from_uuid(row.id, SAMPLE_PREFIX),
            workflow_id=from_uuid(row.workflow_id, "wf"),
            node_id=row.node_id,
            source_run_id=row.source_run_id,
            item_count=row.item_count,
            items=None if row.items is None else list(row.items),
            file_id=row.file_id,
            created_by=row.created_by,
            created_at=row.created_at,
        )

    @staticmethod
    async def _workflow_row(conn: Any, workflow_id: str, *, for_share: bool = False) -> Any:
        found = (
            await conn.execute(
                text(
                    f"SELECT id FROM {SCHEMA}.workflows WHERE id = :id AND state <> 'deleted'"
                    + (" FOR SHARE" if for_share else "")
                ),
                {"id": _row_id(workflow_id, "wf", "workflow.not_found")},
            )
        ).first()
        if found is None:
            raise _error("workflow.not_found")
        return found

    # --- section 3 --------------------------------------------------------------------------

    async def pin_sample(
        self, ctx: TenantContext, workflow_id: str, run_id: str, node_id: str
    ) -> PinnedSample:
        """``pinSampleData``: 201 with the sample; the refusals are the module docstring's."""
        self._admit("pin_sample", ctx)
        await self._may(ctx, EDIT, workflow_id, "workflow.not_found")
        async with scoped_transaction(self._engine, ctx) as conn:
            await self._workflow_row(conn, workflow_id)
        runs = self.runs
        run = await visible_run(runs, ctx, run_id)
        if workflow_of(run) != workflow_id:
            raise _error("run.not_found")
        items = await kept_items(runs, ctx, run, node_id, None)
        scope = run_scope(run)
        body = _jsonl(items)
        threshold = (await runs.get_run_settings(ctx)).item_reference_threshold_mb * BYTES_PER_MB
        file_id: str | None = None
        if len(body) > threshold:
            file_id = await self._store(ctx, workflow_id, node_id, body)
        try:
            async with scoped_transaction(self._engine, ctx) as conn:
                workflow = await self._workflow_row(conn, workflow_id, for_share=True)
                row = (
                    await conn.execute(
                        text(
                            f"INSERT INTO {SCHEMA}.pinned_samples (tenant_id, workflow_id, "
                            "node_id, source_run_id, item_count, items, file_id, created_by, "
                            "source_run_scope, source_run_input) VALUES (:t, :w, :node, :run, "
                            ":count, CAST(:items AS jsonb), :file, :by, CAST(:scope AS jsonb), "
                            "CAST(:input AS jsonb)) "
                            f"RETURNING {_COLUMNS}"
                        ),
                        {
                            "t": to_uuid(ctx.tenant_id, "ten"),
                            "w": workflow.id,
                            "node": node_id,
                            "run": run.id,
                            "count": len(items),
                            "items": None if file_id is not None else _json(items),
                            "file": file_id,
                            "by": ctx.actor.id,
                            "scope": scope.model_dump_json(),
                            # A run that reports no input keeps none here: ``source_input``
                            # then reads M9 and refuses, rather than testing an invented ``{}``.
                            "input": None if run.input is None else _json(dict(run.input)),
                        },
                    )
                ).one()
        except BaseException:
            if file_id is not None:
                await self._discard(ctx, file_id)
            raise
        sample = self._sample(row)
        await self._record(
            ctx,
            "workflows.sample.pinned",
            workflow_id,
            {
                "sample_id": sample.id,
                "node_id": node_id,
                "source_run_id": run.id,
                "item_count": sample.item_count,
                "file_id": file_id,
            },
        )
        return sample

    async def _store(self, ctx: TenantContext, workflow_id: str, node_id: str, body: bytes) -> str:
        async def chunks() -> AsyncIterator[bytes]:
            yield body

        meta = await self.files.store_file(
            ctx,
            OwnerRef(kind="workflow", id=workflow_id),
            f"sample-{node_id}.jsonl",
            FILE_CONTENT_TYPE,
            chunks(),
        )
        return meta.id

    async def _discard(self, ctx: TenantContext, file_id: str) -> None:
        """Delete a sample's file whose row was never written. A failure here is logged and the
        original error is the one the caller sees; the file is the workflow's, so M18's owner
        sweep still reaches it."""
        try:
            await self.files.delete_file(ctx, file_id)
        except Exception:
            logger.exception("a pinned sample's file could not be removed after its row failed")

    async def list_samples(
        self, ctx: TenantContext, workflow_id: str, node_id: str | None, params: PageParams
    ) -> PinnedSamplePage:
        """``listSampleData``: newest first, optionally one node's; the cursor is the last row."""
        self._admit("list_samples", ctx)
        await self._may(ctx, READ, workflow_id, "workflow.not_found")
        after = _sample_cursor(params, ctx)
        async with scoped_transaction(self._engine, ctx) as conn:
            workflow = await self._workflow_row(conn, workflow_id)
            rows = (
                await conn.execute(
                    text(
                        f"SELECT {_COLUMNS} FROM {SCHEMA}.pinned_samples WHERE workflow_id = :w "
                        "AND (CAST(:node AS text) IS NULL OR node_id = :node) "
                        "AND (CAST(:at AS timestamptz) IS NULL "
                        "OR (created_at, id) < (CAST(:at AS timestamptz), CAST(:id AS uuid))) "
                        "ORDER BY created_at DESC, id DESC LIMIT :limit"
                    ),
                    {
                        "w": workflow.id,
                        "node": node_id,
                        "at": None if after is None else after[0],
                        "id": None if after is None else after[1],
                        "limit": params.limit + 1,
                    },
                )
            ).all()
        page = rows[: params.limit]
        cursor = (
            encode_cursor({"at": page[-1].created_at.isoformat(), "id": str(page[-1].id)}, ctx)
            if len(rows) > params.limit and page
            else None
        )
        return PinnedSamplePage(items=[self._sample(r) for r in page], next_cursor=cursor)

    async def unpin_sample(self, ctx: TenantContext, workflow_id: str, sample_id: str) -> None:
        """``unpinSampleData``: 204; ``sample.not_found`` for a sample that is not this
        workflow's, and for a workflow the caller may not read. A sample stored as a file has its
        file deleted through M18 once the row is gone."""
        self._admit("unpin_sample", ctx)
        await self._may(ctx, EDIT, workflow_id, "sample.not_found")
        sample = _row_id(sample_id, SAMPLE_PREFIX, "sample.not_found")
        workflow = _row_id(workflow_id, "wf", "sample.not_found")
        async with scoped_transaction(self._engine, ctx) as conn:
            row = (
                await conn.execute(
                    text(
                        f"DELETE FROM {SCHEMA}.pinned_samples WHERE id = :id AND workflow_id = :w "
                        "RETURNING node_id, source_run_id, item_count, file_id"
                    ),
                    {"id": sample, "w": workflow},
                )
            ).first()
        if row is None:
            raise _error("sample.not_found")
        if row.file_id is not None:
            try:
                await self.files.delete_file(ctx, row.file_id)
            except ApiError as exc:
                # Already deleted (through the files routes or M18's sweep): nothing left to
                # remove, and the unpin itself has happened.
                if exc.code != "file.not_found":
                    raise
        await self._record(
            ctx,
            "workflows.sample.unpinned",
            workflow_id,
            {
                "sample_id": sample_id,
                "node_id": row.node_id,
                "source_run_id": row.source_run_id,
                "item_count": row.item_count,
                "file_id": row.file_id,
            },
        )

    # --- for preview and check --------------------------------------------------------------

    async def may_read(self, ctx: TenantContext, workflow_id: str, missing: str) -> None:
        """``workflow.read`` on this workflow; any refusal is ``missing``."""
        await self._may(ctx, READ, workflow_id, missing)

    async def authorize_read(self, ctx: TenantContext) -> None:
        """``workflow.read`` with no target: the role, and for the assistant's run, that the
        operation it is serving is one it may."""
        await self._authorizer.authorize(ctx, READ)

    async def draft_vars(
        self, ctx: TenantContext, workflow_id: str, missing: str
    ) -> dict[str, Any]:
        """The workflow draft's ``vars`` (``WorkflowSettings.vars``), which an expression reads
        as ``vars``; ``missing`` when the workflow is gone."""
        async with scoped_transaction(self._engine, ctx) as conn:
            found = (
                await conn.execute(
                    text(
                        f"SELECT settings -> 'vars' AS vars FROM {SCHEMA}.workflows "
                        "WHERE id = :id AND state <> 'deleted'"
                    ),
                    {"id": _row_id(workflow_id, "wf", missing)},
                )
            ).first()
        if found is None:
            raise _error(missing)
        return dict(found.vars or {})

    async def draft_scope_shape(
        self, ctx: TenantContext, workflow_id: str, node_id: str
    ) -> ScopeShape | None:
        """``checkExpression``'s ``{workflow_id, node_id}`` (OpenAgenticFramework#628): that node's
        draft scope shape (``draft_scope_shapes``: the declared output shape of its one feeding
        node), ``None`` when it has none. ``workflow.read`` on the workflow (``workflow.not_found``
        for one the caller may not read); ``request.validation`` for a node not in the draft."""
        await self._may(ctx, READ, workflow_id, "workflow.not_found")
        async with scoped_transaction(self._engine, ctx) as conn:
            found = (
                await conn.execute(
                    text(
                        f"SELECT graph, settings FROM {SCHEMA}.workflows "
                        "WHERE id = :id AND state <> 'deleted'"
                    ),
                    {"id": _row_id(workflow_id, "wf", "workflow.not_found")},
                )
            ).first()
        if found is None:
            raise _error("workflow.not_found")
        graph = WorkflowGraph.model_validate(found.graph)
        if node_id not in {n.id for n in graph.nodes}:
            raise ApiError("request.validation", status=422, details={"field": "node_id"})
        settings = WorkflowSettings.model_validate(found.settings)
        return draft_scope_shapes(graph, settings, CATALOGUE_V1, {}).get(node_id)

    async def load_sample(self, ctx: TenantContext, sample_id: str) -> LoadedSample:
        """A sample the caller may read (``workflow.read`` on its workflow), with its items read
        back from M18 when it was stored as a file. ``sample.not_found`` alike for an unknown
        sample, another tenant's (the wall hides it) and one on a workflow the caller may not
        read."""
        sample = _row_id(sample_id, SAMPLE_PREFIX, "sample.not_found")
        async with scoped_transaction(self._engine, ctx) as conn:
            row = (
                await conn.execute(
                    text(
                        "SELECT s.workflow_id, s.node_id, s.items, s.file_id, s.source_run_scope, "
                        "s.source_run_input "
                        f"FROM {SCHEMA}.pinned_samples s JOIN {SCHEMA}.workflows w "
                        "ON w.tenant_id = s.tenant_id AND w.id = s.workflow_id "
                        "WHERE s.id = :id AND w.state <> 'deleted'"
                    ),
                    {"id": sample},
                )
            ).first()
        if row is None:
            raise _error("sample.not_found")
        workflow_id = from_uuid(row.workflow_id, "wf")
        await self._may(ctx, READ, workflow_id, "sample.not_found")
        if row.items is not None:
            items = list(row.items)
        else:
            items = await self._read_file(ctx, row.file_id)
        return LoadedSample(
            id=sample_id,
            workflow_id=workflow_id,
            node_id=row.node_id,
            items=items,
            run=RunScope.model_validate(row.source_run_scope),
            input=None if row.source_run_input is None else dict(row.source_run_input),
        )

    async def source_input(self, ctx: TenantContext, sample: LoadedSample) -> dict[str, Any]:
        """The input of the run ``sample`` was pinned from: the copy on the row, or for a sample
        pinned before the input was kept, the run's own read from M9 under the caller's
        credential (``run.not_found`` once the run is gone or hidden, worded as pinning words it;
        ``workflow.run_data_not_kept`` when it kept no input)."""
        if sample.input is not None:
            return dict(sample.input)
        run = await visible_run(self.runs, ctx, sample.run.id)
        if workflow_of(run) != sample.workflow_id:
            raise _error("run.not_found")
        if run.summary_only or not run.data_kept or run.input is None:
            raise _error("workflow.run_data_not_kept")
        return dict(run.input)

    async def _read_file(self, ctx: TenantContext, file_id: str) -> list[dict[str, Any]]:
        """The items of a sample stored as JSON Lines. M18 checks the caller may read the owning
        workflow again; a file it will not show is the sample not being there."""
        data = bytearray()
        try:
            async for chunk in self.files.open_file(ctx, file_id, None):
                data.extend(chunk)
        except ApiError as exc:
            if exc.code in ("file.not_found", "auth.forbidden"):
                raise _error("sample.not_found") from None
            raise
        return [json.loads(line) for line in bytes(data).splitlines() if line.strip()]


def _sample_cursor(params: PageParams, ctx: TenantContext) -> tuple[str, str] | None:
    """The ``(created_at, id)`` a sample cursor carries, every field checked: a cursor's
    contents are the client's."""
    if params.cursor is None:
        return None
    position = decode_cursor(params.cursor, ctx)
    at, identifier = position.get("at"), position.get("id")
    try:
        if not isinstance(at, str) or not isinstance(identifier, str):
            raise ValueError
        datetime.fromisoformat(at)
        uuid.UUID(identifier)
    except ValueError:
        raise ApiError("request.bad_cursor", status=400) from None
    return at, identifier
