# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""M8's expression preview and check (contract M08 section 3, *Expressions*; oaf-api#59).

**Preview takes a reference, never data** (ADR 0003 point 10). ``previewExpression``'s body names
the expression and exactly one source, ``{run_id, node_id, item_index?}`` or
``{sample_id, item_index?}``; ``extra="forbid"`` makes any other field -- ``item``, ``items``,
``data`` or anything else that could carry an item -- ``request.validation``. The item is loaded
here, through ``M09.get_step_items`` under the caller's credential or from a pinned sample, so a
caller previews only what they may already see.

**No oracle.** A run M9 will not show the caller, another tenant's run, an unknown run and a run
of anything but a workflow the caller may read all answer the same ``run.not_found``, built here
with no details (``samples.visible_run``); a sample is ``sample.not_found`` alike.

**The same library and bounds as M9.** Evaluation is the kernel's ``ExpressionLibrary``
(``oaf_kernel.expressions``, the only evaluator) with ``DEFAULT_BOUNDS``, the scope M9 builds for a
node (``item`` or ``items``, ``run`` with the source run's ``started_at`` as expression time, and
the workflow's ``vars``, here the draft's, since a builder previews the draft they are editing).
The library's evaluation runs in its worker processes; the call is made off the event loop.
The result is capped at 64 KiB as compact JSON (``expression.limit_exceeded``, bound
``preview_result``). An expression error is a 400 with its ``Problem`` (and position) in
``details.problem``.

**Rate limited** through M12's limiter (``PreviewRateLimiter``: 60 per minute per user, 600 per
tenant), ``expression.preview_rate_limited`` with ``Retry-After``. Counted before the source is
loaded, so a refused preview reads nothing.

``checkExpression`` parses and checks only, never evaluates and is not rate limited: against the
``scope_shape`` given, the shape of a sample's items, or the shape of a run node's items; with no
source it only parses. ``type`` is ``None``: the library's check infers no result type.

**The assistant's run** (OpenAgenticFramework#370, oaf-api#533). Both operations' reads are named
for the meta assistant's ``run (on-behalf-of)`` (M15 section 3) and bound to ``run_workflows``,
as ``getWorkflow`` is: every read on the way (the source's workflow, a sample's workflow, M18's
read of a sample stored as a file, M9's step items) is made inside
``serving_bound_targets("run_workflows", ...)`` with the set M15 resolves for the run, so a run or
sample of any other workflow is refused even when its user can see it. A source that does not
resolve is refused as before and never retried as a check with no source; only a source-free
``checkExpression`` asks ``workflow.read`` with no target, which M1 admits for that operation alone.
"""

import asyncio
import json
from collections.abc import Awaitable, Callable
from typing import Any, Literal, Protocol, Self

from oaf_kernel.context import CredentialKind, TenantContext
from oaf_kernel.contracts.m01_identity import serving_bound_targets
from oaf_kernel.contracts.m08_workflows import (
    DEFAULT_BOUNDS,
    ERROR_CODES,
    MAX_SAMPLE_ITEMS,
    MAX_SAMPLE_ITEMS_BYTES,
    PREVIEW_RESULT_MAX_BYTES,
    ExpressionError,
    ExpressionLibrary,
    Problem,
    RunScope,
    Scope,
    ScopeShape,
    Value,
)
from oaf_kernel.errors import ApiError
from oaf_kernel.expressions.check import scope_shape_from_items as _shape_from_items
from oaf_kernel.expressions.check import shape_of
from pydantic import BaseModel, ConfigDict, Field, model_validator

from oaf_api.m08_workflows.samples import (
    WorkflowSamples,
    kept_items,
    run_scope,
    visible_run,
    workflow_of,
)
from oaf_api.m08_workflows.types import NODE_ID

__all__ = [
    "KINDS",
    "CheckExpressionRequest",
    "ExpressionCheck",
    "ExpressionPreview",
    "ExpressionPreviews",
    "PreviewExpressionRequest",
    "PreviewLimiter",
    "cel_type",
]

#: Section 3's Kinds column: ``run`` is the meta assistant's ``run (on-behalf-of)``, which M1
#: admits only for an operation in its list.
KINDS: dict[str, frozenset[CredentialKind]] = {
    "preview_expression": frozenset({"session", "api_key", "run"}),
    "check_expression": frozenset({"session", "api_key", "run"}),
}
#: The body field bounds: the library's own length bound (4,096) is checked by the library and
#: answered as ``expression.limit_exceeded`` with its position; this one only bounds the body.
MAX_EXPRESSION_FIELD = 65_536
MAX_ITEM_INDEX = 1_000_000


#: M8's ``workflows_of_run``: the workflows bound to ``run_workflows`` for the calling run.
RunWorkflowsOf = Callable[[TenantContext], Awaitable[frozenset[str]]]


class PreviewLimiter(Protocol):
    """M12's preview limiter: count this preview, or refuse it (429 with ``Retry-After``)."""

    async def check(self, ctx: TenantContext) -> None: ...


class PreviewExpressionRequest(BaseModel):
    """``previewExpression``'s body: an expression and **one reference** to the item. No field
    accepts item data; an unknown field is ``request.validation``."""

    model_config = ConfigDict(extra="forbid", title="PreviewExpressionRequest")

    expression: str = Field(min_length=1, max_length=MAX_EXPRESSION_FIELD)
    scope: Literal["item", "items"] = "item"
    run_id: str | None = Field(default=None, min_length=1, max_length=80)
    node_id: str | None = Field(default=None, pattern=NODE_ID)
    sample_id: str | None = Field(default=None, min_length=1, max_length=80)
    item_index: int | None = Field(default=None, ge=0, le=MAX_ITEM_INDEX)

    @model_validator(mode="after")
    def _one_reference(self) -> Self:
        by_run = self.run_id is not None or self.node_id is not None
        by_sample = self.sample_id is not None
        if by_run == by_sample:
            raise ValueError("exactly one source: {run_id, node_id} or {sample_id}")
        if by_run and (self.run_id is None or self.node_id is None):
            raise ValueError("a run source names both run_id and node_id")
        if self.scope == "item" and self.item_index is None:
            raise ValueError('item_index is required for scope "item"')
        if self.scope == "items" and self.item_index is not None:
            raise ValueError('scope "items" takes every item; item_index names one')
        return self


class CheckExpressionRequest(BaseModel):
    """``checkExpression``'s body: an expression and at most one of a scope shape, a sample or a
    run's node."""

    model_config = ConfigDict(extra="forbid", title="CheckExpressionRequest")

    expression: str = Field(min_length=1, max_length=MAX_EXPRESSION_FIELD)
    scope_shape: ScopeShape | None = None
    sample_id: str | None = Field(default=None, min_length=1, max_length=80)
    run_id: str | None = Field(default=None, min_length=1, max_length=80)
    node_id: str | None = Field(default=None, pattern=NODE_ID)
    #: A supplied sample (OpenAgenticFramework#628): 1 to 20 objects, at most 64 KiB; checked
    #: against, never evaluated, and no tenant row is read.
    sample_items: list[dict[str, Any]] | None = Field(
        default=None, min_length=1, max_length=MAX_SAMPLE_ITEMS
    )
    #: A node of a draft (OpenAgenticFramework#628), with ``node_id``: its draft scope shape.
    workflow_id: str | None = Field(default=None, min_length=1, max_length=80)

    @model_validator(mode="after")
    def _at_most_one_source(self) -> Self:
        if self.run_id is not None and self.workflow_id is not None:
            raise ValueError("name a run or a workflow, not both")
        by_node = self.run_id is not None or self.workflow_id is not None
        if by_node != (self.node_id is not None):
            raise ValueError("a run or draft source names its node_id, and only then")
        given = [
            self.scope_shape is not None,
            self.sample_id is not None,
            by_node,
            self.sample_items is not None,
        ]
        if sum(given) > 1:
            raise ValueError(
                "at most one of scope_shape, sample_id, sample_items, {run_id, node_id} or "
                "{workflow_id, node_id}"
            )
        if self.sample_items is not None:
            size = len(json.dumps(self.sample_items, separators=(",", ":"), default=str).encode())
            if size > MAX_SAMPLE_ITEMS_BYTES:
                raise ValueError("sample_items is larger than 64 KiB")
        return self


class ExpressionPreview(BaseModel):
    """``previewExpression``'s answer: the value and its CEL type name."""

    model_config = ConfigDict(title="ExpressionPreview")

    value: Value
    type: str


class ExpressionCheck(BaseModel):
    """``checkExpression``'s answer: every problem found, each with its position."""

    model_config = ConfigDict(title="ExpressionCheck")

    problems: list[Problem]
    type: str | None = None


def cel_type(value: Value) -> str:
    """The CEL type name of a JSON value as the library returns it (ADR 0003 point 4)."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, int):
        return "int"
    if isinstance(value, float):
        return "double"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "list"
    return "map"


def _expression_error(problem: Problem) -> ApiError:
    return ApiError(
        problem.code,
        status=ERROR_CODES.get(problem.code, 400),
        details={"problem": problem.model_dump(mode="json")},
    )


def _index_out_of_range() -> ApiError:
    return ApiError("request.validation", status=422, details={"field": "item_index"})


class ExpressionPreviews:
    """``previewExpression`` and ``checkExpression``."""

    def __init__(
        self,
        samples: WorkflowSamples,
        *,
        library: ExpressionLibrary | None,
        limiter: PreviewLimiter | None,
        run_workflows: RunWorkflowsOf | None = None,
    ) -> None:
        self._samples = samples
        self._library = library
        self._limiter = limiter
        self._run_workflows = run_workflows

    async def _bound(self, ctx: TenantContext) -> frozenset[str]:
        """``run_workflows`` for the assistant's run (M15's answer through M8); empty for any
        other caller, or while nothing resolves it, which binds no workflow at all."""
        if ctx.credential != "run" or self._run_workflows is None:
            return frozenset()
        return await self._run_workflows(ctx)

    @staticmethod
    def _admit(operation: str, ctx: TenantContext) -> None:
        if ctx.credential not in KINDS[operation]:
            raise ApiError("auth.credential_kind_not_accepted", status=403)

    @property
    def library(self) -> ExpressionLibrary:
        if self._library is None:
            raise ApiError("platform.unavailable", status=503)
        return self._library

    async def _run_source(
        self, ctx: TenantContext, run_id: str, node_id: str, item_index: int | None
    ) -> tuple[str, list[dict[str, Any]], RunScope]:
        """A run node's items, if the caller may see the run **and** read its workflow; every
        refusal on the way is the one ``run.not_found``."""
        runs = self._samples.runs
        run = await visible_run(runs, ctx, run_id)
        workflow_id = workflow_of(run)
        await self._samples.may_read(ctx, workflow_id, "run.not_found")
        items = await kept_items(runs, ctx, run, node_id, item_index)
        return workflow_id, items, run_scope(run)

    # --- previewExpression ------------------------------------------------------------------

    async def preview(
        self, ctx: TenantContext, body: PreviewExpressionRequest
    ) -> ExpressionPreview:
        self._admit("preview_expression", ctx)
        library = self.library
        if self._limiter is None:
            raise ApiError("platform.unavailable", status=503)
        await self._limiter.check(ctx)
        with serving_bound_targets("run_workflows", await self._bound(ctx)):
            return await self._preview(ctx, library, body)

    async def _preview(
        self, ctx: TenantContext, library: ExpressionLibrary, body: PreviewExpressionRequest
    ) -> ExpressionPreview:
        index = body.item_index
        if body.sample_id is not None:
            sample = await self._samples.load_sample(ctx, body.sample_id)
            workflow_id, items, run = sample.workflow_id, sample.items, sample.run
            missing = "sample.not_found"
            if index is not None:
                if index >= len(items):
                    raise _index_out_of_range()
                items = [items[index]]
        else:
            assert body.run_id is not None and body.node_id is not None
            workflow_id, items, run = await self._run_source(ctx, body.run_id, body.node_id, index)
            if index is not None and len(items) != 1:
                raise ApiError("run.step_not_found", status=404)
            missing = "run.not_found"
        scope = Scope(
            item=items[0] if body.scope == "item" else None,
            items=list(items) if body.scope == "items" else None,
            node={},
            run=run,
            vars=await self._samples.draft_vars(ctx, workflow_id, missing),
        )
        value = await asyncio.to_thread(self._evaluate, library, body.expression, scope)
        try:
            encoded = json.dumps(
                value, separators=(",", ":"), ensure_ascii=False, allow_nan=False
            ).encode()
        except ValueError:
            # A double division by zero is infinity or NaN in CEL; JSON has no such number, so
            # the result cannot be shown. A typed error, never a 500.
            raise _expression_error(
                Problem(
                    code="expression.type_mismatch",
                    message_key="expression.type_mismatch",
                    params={"reason": "non_finite_number"},
                )
            ) from None
        if len(encoded) > PREVIEW_RESULT_MAX_BYTES:
            raise _expression_error(
                Problem(
                    code="expression.limit_exceeded",
                    message_key="expression.limit_exceeded",
                    params={"bound": "preview_result", "limit": PREVIEW_RESULT_MAX_BYTES},
                )
            )
        return ExpressionPreview(value=value, type=cel_type(value))

    @staticmethod
    def _evaluate(library: ExpressionLibrary, text: str, scope: Scope) -> Value:
        """Parse and evaluate with ``DEFAULT_BOUNDS``, as M9 does for a node."""
        try:
            expr = library.parse(text, DEFAULT_BOUNDS)
            return library.evaluate(expr, scope, DEFAULT_BOUNDS)
        except ExpressionError as exc:
            raise _expression_error(exc.problem) from None

    # --- checkExpression --------------------------------------------------------------------

    async def check(self, ctx: TenantContext, body: CheckExpressionRequest) -> ExpressionCheck:
        self._admit("check_expression", ctx)
        library = self.library
        with serving_bound_targets("run_workflows", await self._bound(ctx)):
            shape = await self._check_shape(ctx, body)
        try:
            expr = library.parse(body.expression, DEFAULT_BOUNDS)
        except ExpressionError as exc:
            return ExpressionCheck(problems=[exc.problem])
        if shape is None:
            return ExpressionCheck(problems=[])
        return ExpressionCheck(problems=library.check(expr, shape))

    async def _check_shape(
        self, ctx: TenantContext, body: CheckExpressionRequest
    ) -> ScopeShape | None:
        """The shape ``checkExpression`` checks against: the one given, a sample's or a run
        node's. A named source that does not resolve is its own refusal, never a check with no
        source."""
        shape: ScopeShape | None = body.scope_shape
        if body.sample_id is not None:
            sample = await self._samples.load_sample(ctx, body.sample_id)
            shape = await self._shape(ctx, sample.workflow_id, sample.items, "sample.not_found")
        elif body.run_id is not None and body.node_id is not None:
            workflow_id, items, _ = await self._run_source(ctx, body.run_id, body.node_id, None)
            shape = await self._shape(ctx, workflow_id, items, "run.not_found")
        elif body.workflow_id is not None and body.node_id is not None:
            shape = await self._samples.draft_scope_shape(ctx, body.workflow_id, body.node_id)
        elif body.sample_items is not None:
            # Source-free like a scope shape: nothing evaluated, no tenant row read.
            await self._samples.authorize_read(ctx)
            shape = ScopeShape(item=_shape_from_items(body.sample_items).item)
        else:
            # A scope shape, or nothing: no workflow names the target, so M1 checks the role
            # (and, for the assistant's run, that this operation is one it may serve).
            await self._samples.authorize_read(ctx)
        return shape

    async def _shape(
        self, ctx: TenantContext, workflow_id: str, items: list[dict[str, Any]], missing: str
    ) -> ScopeShape:
        """The item shape of ``items`` (every field any item has, with its JSON types) and the
        types of the workflow draft's ``vars``."""
        item = _shape_from_items(items).item
        found = await self._samples.draft_vars(ctx, workflow_id, missing)
        return ScopeShape(item=item, vars={k: shape_of(v) for k, v in found.items()})
