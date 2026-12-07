# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""A test run's input from its trigger (contract M08 *Amendments (2026-11-28,
OpenAgenticFramework#612)*).

The tester's RSS-triggered workflow was tested with an empty ``{}`` item every time, so nothing was
read from the feed and the assistant "fixed" the failure by making every field optional. A test run
asked for with no input now takes a real sample from the **entry node** the run starts at -- the
node M9's ``entry_node`` picks for a ``startRun``: the first ``trigger.api``, else the first
``trigger.manual``, else the graph's first trigger node -- and fails clearly when none can be had:

=========================================  ====================================================
Entry node                                 The input
=========================================  ====================================================
``trigger.watcher``, ``rss``/``http_poll``  ``M11.sample_watcher`` of the node's settings
``trigger.schedule``                        ``{slot}`` for the current minute
``trigger.manual``, ``trigger.api``         ``{}`` when its ``input_schema`` needs no field
anything else                               ``workflow.test_input_required``
=========================================  ====================================================

A webhook entry is ``workflow.test_input_required`` here, not the last payload it received: a draft
has no trigger rows of its own, and reading a published version's last kept run input is left to a
follow-up. The person gives a sample instead.

M11's ``trigger.sample_failed`` / ``sample_empty`` / ``sample_unavailable`` are answered as
``workflow.trigger_sample_failed`` (502, ``{node_id, reason}``). Everything here happens before the
snapshot is frozen, so a failure freezes, starts and spends nothing.
"""

from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any, Protocol

from oaf_kernel.agent_input import apply_input_defaults
from oaf_kernel.context import TenantContext
from oaf_kernel.contracts.m08_workflows import (
    ERROR_CODES,
    Node,
    WorkflowGraph,
    WorkflowTestRunSample,
)
from oaf_kernel.contracts.m11_triggers import TriggerSample, WatcherSpec, slot_key
from oaf_kernel.errors import ApiError
from pydantic import ValidationError

__all__ = ["TriggerSampler", "entry_trigger", "input_from_trigger"]

#: M11's codes a sample fetch answers, each read as ``workflow.trigger_sample_failed``.
_SAMPLE_CODES = frozenset(
    {"trigger.sample_failed", "trigger.sample_empty", "trigger.sample_unavailable"}
)
_START_RUN_ENTRIES = ("trigger.api", "trigger.manual")


class TriggerSampler(Protocol):
    """``M11.sample_watcher`` over oaf-triggers' internal listener, under the caller's
    credential."""

    async def sample_watcher(self, ctx: TenantContext, spec: WatcherSpec) -> TriggerSample: ...


def entry_trigger(graph: WorkflowGraph) -> Node | None:
    """The trigger node a test run starts at, as M9's ``entry_node`` picks it for a
    ``startRun``."""
    triggers = [n for n in graph.nodes if n.kind.slug.startswith("trigger.")]
    for slug in _START_RUN_ENTRIES:
        for node in triggers:
            if node.kind.slug == slug:
                return node
    return triggers[0] if triggers else None


def _required(node: Node | None) -> ApiError:
    details: dict[str, Any] = {}
    if node is not None:
        details = {"node_id": node.id, "kind": node.kind.slug}
    return ApiError(
        "workflow.test_input_required",
        status=ERROR_CODES["workflow.test_input_required"],
        details=details,
    )


def _sample_failed(node: Node, exc: ApiError) -> ApiError:
    reason = exc.code
    if exc.code == "trigger.sample_failed":
        found = (exc.details or {}).get("reason")
        reason = found if isinstance(found, str) and found else "egress.unreachable"
    return ApiError(
        "workflow.trigger_sample_failed",
        status=ERROR_CODES["workflow.trigger_sample_failed"],
        details={"node_id": node.id, "reason": reason},
    )


async def input_from_trigger(
    ctx: TenantContext,
    graph: WorkflowGraph,
    sampler: TriggerSampler | None,
    *,
    now: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> tuple[dict[str, Any], WorkflowTestRunSample]:
    """The input of a test run asked for with ``input_source = "trigger"``, and the sample line
    its answer carries."""
    node = entry_trigger(graph)
    if node is None:
        raise _required(None)
    slug = node.kind.slug
    if slug == "trigger.watcher":
        try:
            spec = WatcherSpec.model_validate(node.settings)
        except ValidationError:
            raise _required(node) from None
        if not isinstance(spec.source, str):
            # A connector watcher: fetching one would use the connection's secret outside a
            # firing job (M11 point 1), so the person gives a sample.
            raise _required(node)
        if sampler is None:
            raise ApiError("platform.unavailable", status=503)
        try:
            sample = await sampler.sample_watcher(ctx, spec)
        except ApiError as exc:
            if exc.code in _SAMPLE_CODES:
                raise _sample_failed(node, exc) from None
            raise
        return dict(sample.item), WorkflowTestRunSample(
            source="trigger",
            node_id=node.id,
            kind=slug,
            item_key=sample.item_key,
            title=sample.title,
            fetched_at=sample.fetched_at,
        )
    if slug == "trigger.schedule":
        minute = now().astimezone(UTC).replace(second=0, microsecond=0)
        return {"slot": slot_key(minute)}, WorkflowTestRunSample(
            source="trigger", node_id=node.id, kind=slug, fetched_at=minute
        )
    if slug in _START_RUN_ENTRIES:
        schema = node.settings.get("input_schema")
        filled = apply_input_defaults(schema if isinstance(schema, dict) else None, {})
        required = schema.get("required", []) if isinstance(schema, dict) else []
        if isinstance(required, list) and any(key not in filled for key in required):
            raise _required(node)
        return filled, WorkflowTestRunSample(source="trigger", node_id=node.id, kind=slug)
    raise _required(node)
