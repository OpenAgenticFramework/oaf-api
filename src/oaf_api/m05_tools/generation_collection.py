# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""Collecting release generations nothing resolves against (contract M05 *Amendments (2026-12-10,
OpenAgenticFramework#35)*, ruling U6-12).

Every release that changes engines or platform packages adds a generation row, and nothing deletes
one on its own. Once a published version can be moved forward (``migrateAgentGeneration``,
``migrateWorkflowGeneration``), an old generation can become unused. This is the one way to drop
it, and only an operator runs it, through ``oaf-admin collect-generations``.

**When a generation goes.** Only when it is not the current one, no agent or workflow version and
no test snapshot names it (M06 and M08), and no run that can still be claimed names it (M09).

**No reference can appear during a collection.** Candidates are first marked ``collecting`` under
the installation lock the release step takes (``RELEASE_LOCK``, exclusive). Every write that stores
a generation takes that lock shared until its row is stored, and refuses a generation marked
``collecting`` (``release_generations.hold_generation``). So marking waits for the writes already
in flight, and a later write either names a generation that is current (never a
candidate) or sees the mark. Then M06, M08 and M09 are read. A candidate in use goes back to stored,
and so does every candidate when the collection stops for any reason.

**An answer that cannot be read keeps everything.** If M06, M08 or M09 cannot answer, nothing is
deleted and the outcome names which one could not.

**Images are listed, never removed.** ``unreferenced_images`` is every image digest a collected
generation named that no remaining generation names; removing one is the operator's act.
"""

import json
import logging
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any, Protocol

from oaf_kernel.contracts.m05_tools import GenerationCollection, KeepReason, KeptGeneration
from oaf_kernel.db import maintenance_transaction
from oaf_kernel.errors import ApiError
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_api.m05_tools.release_generations import RELEASE_LOCK
from oaf_api.m06_agents.generations import agent_generations_in_use
from oaf_api.m08_workflows.generations import workflow_generations_in_use

__all__ = [
    "CollectionRefused",
    "GenerationCollector",
    "RunGenerations",
    "UnavailableRunGenerations",
    "check_generation_storable",
    "stored_generation_images",
]

logger = logging.getLogger(__name__)

_TABLE = "m05_tools.installation_release_generations"


class RunGenerations(Protocol):
    """M09's ``generations_in_use``: every generation recorded on a run that is not finished."""

    async def generations_in_use(self) -> set[str]: ...


class UnavailableRunGenerations:
    """The M09 answer when this process has no way to ask M09. It raises, so a collection keeps
    every generation rather than reading "no runs" from a question nobody asked."""

    def __init__(self, reason: str) -> None:
        self._reason = reason

    async def generations_in_use(self) -> set[str]:
        raise RuntimeError(self._reason)


class CollectionRefused(Exception):
    """A module could not answer, so nothing was collected. ``module`` names it."""

    def __init__(self, module: str, reason: str) -> None:
        super().__init__(f"{module} could not answer: {reason}")
        self.module = module
        self.reason = reason


async def check_generation_storable(conn: AsyncConnection, generation: str) -> None:
    """Refuse ``generation`` as a migration target when it is marked ``collecting`` or not stored
    (``request.validation``, field ``target_generation``: the caller named it). Under
    ``hold_generation`` in a write's transaction, or alone for an early answer."""
    row = (
        await conn.execute(
            text(f"SELECT collecting FROM {_TABLE} WHERE generation = :g"), {"g": generation}
        )
    ).one_or_none()
    if row is None or row.collecting:
        raise ApiError("request.validation", status=400, details={"field": "target_generation"})


def _images(engine_descriptors: Any) -> set[str]:
    if isinstance(engine_descriptors, str):
        engine_descriptors = json.loads(engine_descriptors)
    engines = (engine_descriptors or {}).get("engines") or []
    return {e["image_digest"] for e in engines if isinstance(e, dict) and e.get("image_digest")}


async def stored_generation_images(engine: AsyncEngine) -> list[tuple[str, bool, list[str]]]:
    """Every stored generation, oldest first, with whether it is current and the engine images
    it names. A host with no registry access pre-loads these: the runner pulls an older
    generation's image by its digest only when it can reach the registry. Read on its own, so it
    answers even when a collection cannot (``CollectionRefused``)."""
    async with maintenance_transaction(engine) as conn:
        rows = (
            await conn.execute(
                text(
                    f"SELECT generation, is_current, engine_descriptors FROM {_TABLE} "
                    "ORDER BY recorded_at, generation"
                )
            )
        ).all()
    return [(r.generation, bool(r.is_current), sorted(_images(r.engine_descriptors))) for r in rows]


@dataclass
class _Answers:
    agent_versions: set[str] = field(default_factory=set)
    workflow_versions: set[str] = field(default_factory=set)
    snapshots: set[str] = field(default_factory=set)
    runs: set[str] = field(default_factory=set)

    def reasons(self, generation: str) -> tuple[KeepReason, ...]:
        found: list[KeepReason] = []
        if generation in self.agent_versions:
            found.append("agent_version")
        if generation in self.workflow_versions:
            found.append("workflow_version")
        if generation in self.snapshots:
            found.append("test_snapshot")
        if generation in self.runs:
            found.append("run")
        return tuple(found)


class GenerationCollector:
    """``collect_release_generations`` on the maintenance login (``oaf_maint``), the only
    authority it runs under: M17's ``oaf-admin collect-generations`` is its one caller, and no
    release step, sweep or upgrade calls it."""

    def __init__(self, engine: AsyncEngine, runs: RunGenerations) -> None:
        self._engine = engine
        self._runs = runs

    async def collect_release_generations(self, *, dry_run: bool) -> GenerationCollection:
        """Delete every generation nothing resolves against; with ``dry_run``, only say which.
        Raises ``CollectionRefused`` naming the module that could not answer, having deleted
        nothing and left every candidate a valid migration target."""
        candidates, current = await self._mark(dry_run=dry_run)
        try:
            answers = await self._answers()
            in_use = {g for g in candidates if answers.reasons(g)}
            collected = sorted(set(candidates) - in_use)
            kept = [KeptGeneration(generation=g, reasons=("current",)) for g in current]
            kept += [
                KeptGeneration(generation=g, reasons=answers.reasons(g)) for g in sorted(in_use)
            ]
            images = await self._finish(candidates, collected, delete=not dry_run)
        except BaseException:
            if not dry_run:
                await self._unmark(candidates)
            raise
        return GenerationCollection(
            collected=tuple(collected),
            kept=tuple(kept),
            unreferenced_images=tuple(sorted(images)),
        )

    async def _mark(self, *, dry_run: bool) -> tuple[list[str], list[str]]:
        """Every generation that is not current, marked ``collecting`` under the exclusive lock
        (not marked for a dry run, which deletes nothing). A row still marked by a collection
        that died before clearing it is a candidate again, so a crash cannot strand a mark. Two
        collections at once cannot delete a row in use: the delete requires the mark, and either
        one clears it for a row in use."""
        async with maintenance_transaction(self._engine) as conn:
            await conn.execute(
                text("SELECT pg_advisory_xact_lock(:a, :b)"),
                {"a": RELEASE_LOCK[0], "b": RELEASE_LOCK[1]},
            )
            rows = (
                await conn.execute(
                    text(
                        f"SELECT generation, is_current FROM {_TABLE} "
                        "ORDER BY recorded_at, generation"
                    )
                )
            ).all()
            current = [r.generation for r in rows if r.is_current]
            candidates = [r.generation for r in rows if not r.is_current]
            if candidates and not dry_run:
                await conn.execute(
                    text(
                        f"UPDATE {_TABLE} SET collecting = true "
                        "WHERE generation = ANY(:g) AND NOT is_current"
                    ),
                    {"g": candidates},
                )
        return candidates, current

    async def _answers(self) -> _Answers:
        """M06 and M08 (in this process, on this login), then M09 (its service path)."""
        answers = _Answers()
        try:
            async with maintenance_transaction(self._engine) as conn:
                answers.agent_versions, agent_snapshots = await agent_generations_in_use(conn)
        except Exception as exc:
            raise CollectionRefused("M06", type(exc).__name__) from None
        try:
            async with maintenance_transaction(self._engine) as conn:
                answers.workflow_versions, flow_snapshots = await workflow_generations_in_use(conn)
        except Exception as exc:
            raise CollectionRefused("M08", type(exc).__name__) from None
        answers.snapshots = agent_snapshots | flow_snapshots
        try:
            answers.runs = set(await self._runs.generations_in_use())
        except Exception as exc:
            raise CollectionRefused("M09", str(exc) or type(exc).__name__) from None
        return answers

    async def _finish(
        self, candidates: Iterable[str], collected: list[str], *, delete: bool
    ) -> set[str]:
        """Delete ``collected`` (unless a dry run), put every other candidate back to stored, and
        answer the image digests the collected generations named that no remaining one names."""
        candidates = list(candidates)
        async with maintenance_transaction(self._engine) as conn:
            rows = (
                await conn.execute(text(f"SELECT generation, engine_descriptors FROM {_TABLE}"))
            ).all()
            going = set(collected)
            named_by_going: set[str] = set()
            named_by_staying: set[str] = set()
            for r in rows:
                (named_by_going if r.generation in going else named_by_staying).update(
                    _images(r.engine_descriptors)
                )
            if delete:
                if collected:
                    await conn.execute(
                        text(
                            f"DELETE FROM {_TABLE} WHERE generation = ANY(:g) AND collecting "
                            "AND NOT is_current"
                        ),
                        {"g": collected},
                    )
                staying = [g for g in candidates if g not in going]
                if staying:
                    await conn.execute(
                        text(f"UPDATE {_TABLE} SET collecting = false WHERE generation = ANY(:g)"),
                        {"g": staying},
                    )
        return named_by_going - named_by_staying

    async def _unmark(self, candidates: list[str]) -> None:
        if not candidates:
            return
        try:
            async with maintenance_transaction(self._engine) as conn:
                await conn.execute(
                    text(f"UPDATE {_TABLE} SET collecting = false WHERE generation = ANY(:g)"),
                    {"g": candidates},
                )
        except Exception:
            # The marks stay until the next collection, which takes marked rows as candidates
            # again. Until then those generations are refused as migration targets.
            logger.error("collect-generations could not clear its marks on %s", candidates)
            raise
