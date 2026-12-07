# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""The grace-end purge run (contract M02 section 2, *Grace-end purge*; rulings R6, R16).

``run_grace_end_purge(engine)`` is installation maintenance: ``engine`` is the maintenance login's,
and nothing here carries a tenant credential or names a tenant from input. For each tenant whose
grace has ended it runs, in this order:

1. ``oaf.claim_grace_end_purge()`` (A25) -- one due tenant, its ``purge_schedule`` row marked
   claimed. The claim commits on its own, so a failure further on leaves the tenant claimed and
   A25 offers it again on a later run (oldest claim first, after every unclaimed one);
2. each module's own ``<schema>.purge_tenant_rows(uuid)``, in the contracts README's order, each
   followed by that module's own ``module_steps[schema]`` -- the part of a module's purge that
   is not a database row, such as M18's stored objects (oaf-api#30). The guard's ``PURGE_STEPS``
   names the modules that have one, and the run refuses to start without each of them. The step
   is handed the claimed tenant and nothing else, and a step that raises stops the tenant like any
   failed module purge. The production run is ``oaf_api.tenant_purge.run_tenant_purge``, which
   supplies them;
3. ``oaf.purge_tenant_authority_rows(uuid)`` (A45), M1's ``oaf`` rows;
4. ``oaf.complete_grace_end_purge(uuid)`` (A26): M2's own rows, the ``tenants`` row last, and
   ``tenancy.tenant.purged`` into the installation stream.

Each step is its own transaction. Every module purge deletes ``WHERE tenant_id = X`` and is
idempotent, so a run that stops half-way is finished by the next one from the start.

**A26 runs only after every earlier step for that tenant succeeded** (ruled on oaf-api#206). A26
itself refuses nothing of the kind -- it checks the claim, not what the modules did -- and once it
has deleted the ``tenants`` row the claim is gone, so nothing would ever call a module's purge for
that tenant again: its rows would stay for good. So any failure stops that tenant at once, before
A26, and the run moves on.

**The run is bounded.** A25 has no lease: a tenant whose purge keeps failing is offered again
immediately, so a loop of "claim, fail, claim" would never end. The run therefore processes each
tenant **at most once**, stopping when A25 offers one it has already seen -- which, because A25
offers unclaimed rows first and then the oldest claims, means every other due tenant has had its
turn -- and also stops after ``limit`` tenants whatever happens. The publisher purged while its
buyers still exist (OpenAgenticFramework/OpenAgenticFramework#194), whose A26 fails on the
self-referencing foreign key every time, is exactly such a tenant: it is tried once per run and
does not hold the run.

**The hold is reported** (oaf-api#219). A25 does not offer a tenant any ``tenants`` row still names
as its parent, which is how a publisher that deleted itself with a buyer inside its own grace waits
for that buyer. Nothing in the run itself would say so, so after each run
``oaf.count_purges_held_by_buyers()`` is read and a non-zero count logged as a warning. It is a
count and names no tenant. ``purges_held_by_buyers`` answers it on its own for a caller that wants
the number rather than the log line.

**Which modules.** ``PURGE_ORDER`` is the contracts README's list of module schemas with tenant
tables, in its order. For each one:

* its ``purge_tenant_rows(uuid)`` exists: called;
* it does not, and the module's purge belongs to a later phase than this release
  (``PURGING_MODULES``), or the module has not yet landed at that phase (the guard's
  ``PHASE_HEADS``): passed over **only if the module holds no row of the tenant** (M18's
  tombstones, kept on purpose, do not count); if it holds one, the tenant is not completed and
  stays claimed, since nothing could remove that row (oaf-api#25 review);
* it does not, its purge is due at this phase, and **its schema does not exist**: the module is not
  shipped in this installation, so it holds no rows (M4 until oaf-api#17);
* it does not, its purge is due, **and its schema exists**: the module's rows exist and nothing can
  remove them, so the tenant is not completed. Fail closed: the guard refuses that state on
  migrate too, and this is the second fence, at the moment it would strand rows.

A schema holding a ``purge_tenant_rows`` that ``PURGE_ORDER`` does not name is refused before any
claim: the run would otherwise complete tenants whose rows in that module it never removed.

Run in production by ``oaf_api.tenant_purge.run_tenant_purge`` (``oaf-files-maintenance``, on the
maintenance login), which supplies every registered module step; not scheduled here (audit A8).
"""

import logging
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Literal
from uuid import UUID

from oaf_kernel.db import maintenance_transaction
from oaf_kernel.ids import from_uuid
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oaf_api.db.guard.check import module_landed
from oaf_api.db.guard.manifest import CURRENT_PHASE, PURGE_KEEPS, PURGE_STEPS, PURGING_MODULES

logger = logging.getLogger(__name__)

# The contracts README's list (after A109), in its order: every module schema with tenant tables,
# each with its own maintenance definer. Read from the guard's PURGING_MODULES rather than spelled
# out, for two reasons: the guard is what requires each of those definers to exist by its phase,
# so the run and the requirement cannot drift apart; and a module's code may not name another
# module's schema (oaf-lint), which a list written here would do fourteen times. The README orders
# them by module number, which is what sorting the zero-padded names gives;
# tests/m02/test_purge.py asserts the result equals the kernel suite's MODULE_PURGE_SCHEMAS.
PURGE_ORDER: tuple[str, ...] = tuple(sorted(PURGING_MODULES))

# The two steps after the modules', named as the suite names them.
AUTHORITY_STEP = "oaf"
TENANCY_STEP = "m02_tenancy"

# A run's upper bound, whatever A25 answers. Far above a day's deletions; it exists so that no
# answer of A25's, however wrong, can keep a run going for ever.
DEFAULT_LIMIT = 1000

Outcome = Literal["purged", "not_shipped", "later_phase"]

_CLAIM = text("SELECT oaf.claim_grace_end_purge()")
_HELD_BY_BUYERS = text("SELECT oaf.count_purges_held_by_buyers()")
_AUTHORITY = text("SELECT oaf.purge_tenant_authority_rows(:t)")
_COMPLETE = text("SELECT oaf.complete_grace_end_purge(:t)")
_DEFINER = text("SELECT to_regprocedure(:sig) IS NOT NULL")
_SCHEMA = text("SELECT to_regnamespace(:schema) IS NOT NULL")
# Every schema that holds a function of this name and signature, system schemas aside.
_ALL_PURGES = text(
    "SELECT n.nspname FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace "
    "WHERE p.proname = 'purge_tenant_rows' AND p.pronargs = 1 "
    "AND p.proargtypes[0] = 'uuid'::regtype "
    "AND n.nspname NOT IN ('pg_catalog', 'information_schema')"
)


class PurgeNotCovered(RuntimeError):
    """The database holds a module purge this run does not know, or lacks one it must call."""


@dataclass(frozen=True)
class PurgeStep:
    """One step of one tenant's purge, reported to ``on_step`` after it has committed."""

    tenant_id: str
    step: str  # a schema of PURGE_ORDER, then AUTHORITY_STEP, then TENANCY_STEP
    outcome: Outcome


StepObserver = Callable[[PurgeStep], None]
# A module's own non-row step, run right after its purge_tenant_rows for the claimed tenant.
ModuleStep = Callable[[UUID], Awaitable[None]]


async def run_grace_end_purge(
    engine: AsyncEngine,
    *,
    limit: int = DEFAULT_LIMIT,
    on_step: StepObserver | None = None,
    module_steps: Mapping[str, ModuleStep] | None = None,
) -> int:
    """Purge every tenant whose grace has ended, each at most once; how many were completed.

    "Completed" is A26 having run: the tenant's rows are gone everywhere and its ``tenants`` row
    with them. A tenant whose purge failed is not counted, keeps its claim and is logged.
    """
    await _refuse_unknown_purges(engine)
    steps = dict(module_steps or {})
    unknown = sorted(set(steps) - set(PURGE_ORDER))
    if unknown:
        raise PurgeNotCovered(f"module steps for {unknown}, which the grace-end purge does not run")
    # A registered step is not optional (``PURGE_STEPS``): without it the run would complete
    # tenants whose stored objects remain. Refused before any claim.
    missing = sorted(PURGE_STEPS - set(steps))
    if missing:
        raise PurgeNotCovered(f"no module step given for {missing}, which every run must take")
    seen: set[UUID] = set()
    completed = 0
    while len(seen) < limit:
        async with maintenance_transaction(engine) as conn:
            tenant = (await conn.execute(_CLAIM)).scalar_one_or_none()
        if tenant is None or tenant in seen:
            # None: nothing is due. Seen: every other due tenant has had its turn this run (A25
            # offers unclaimed rows first, then the oldest claim), so the next offer is a repeat.
            break
        seen.add(tenant)
        try:
            await _purge_one(engine, tenant, on_step, steps)
        except Exception:  # noqa: BLE001 -- one tenant's failure must not stop the others
            # The tenant id is an internal id, not a secret; nothing else from the error is
            # chosen here, and the claim stays for a later run.
            logger.exception("grace-end purge stopped before completion for one tenant: %s", tenant)
            continue
        completed += 1
    await _report_holds(engine)
    return completed


async def purges_held_by_buyers(engine: AsyncEngine) -> int:
    """How many due purges A25 is passing over because a buyer's row still names the tenant.

    The count is A25's own three conditions (oaf-api#219): the grace has ended, the ``tenants``
    row still says ``deleted``, and some ``tenants`` row still names it as its parent. It is a
    count of tenants and names none of them, so it carries no tenant data.
    """
    async with maintenance_transaction(engine) as conn:
        return int((await conn.execute(_HELD_BY_BUYERS)).scalar_one())


async def _report_holds(engine: AsyncEngine) -> None:
    """Log the hold, so a tenant whose purge never happens is not silent (oaf-api#219).

    A publisher that deleted itself while a buyer of its own was inside its grace is not offered
    for purge until that buyer's rows are gone, and nothing else in the run says so: A25 simply
    answers the next tenant. Reading it cannot fail the run -- the purge itself has already
    committed what it committed -- so a failure here is logged and nothing more.
    """
    try:
        held = await purges_held_by_buyers(engine)
    except Exception:  # noqa: BLE001 -- a report is never why a finished purge run fails
        logger.exception("grace-end purge could not read how many purges are held behind a buyer")
        return
    if held:
        logger.warning(
            "grace-end purge: %d tenant(s) due for purge are held behind a buyer row", held
        )


async def _purge_one(
    engine: AsyncEngine,
    tenant: UUID,
    on_step: StepObserver | None,
    steps: Mapping[str, ModuleStep],
) -> None:
    """Every step for one claimed tenant, A26 last and only if all the others succeeded."""
    ten = from_uuid(tenant, "ten")
    for schema in PURGE_ORDER:
        outcome = await _purge_module(engine, schema, tenant)
        step = steps.get(schema)
        if step is not None:
            await step(tenant)
        _report(on_step, PurgeStep(ten, schema, outcome))
    async with maintenance_transaction(engine) as conn:
        await conn.execute(_AUTHORITY, {"t": tenant})
    _report(on_step, PurgeStep(ten, AUTHORITY_STEP, "purged"))
    async with maintenance_transaction(engine) as conn:
        await conn.execute(_COMPLETE, {"t": tenant})
    _report(on_step, PurgeStep(ten, TENANCY_STEP, "purged"))


async def _purge_module(engine: AsyncEngine, schema: str, tenant: UUID) -> Outcome:
    signature = f"{schema}.purge_tenant_rows(uuid)"
    async with maintenance_transaction(engine) as conn:
        if (await conn.execute(_DEFINER, {"sig": signature})).scalar_one():
            # The schema name is one of PURGE_ORDER's literals, never input.
            await conn.execute(
                text(f"SELECT {schema}.purge_tenant_rows(:t)"),  # noqa: S608
                {"t": tenant},
            )
            return "purged"
        phase = PURGING_MODULES[schema]
        if phase > CURRENT_PHASE or not await _landed(conn, schema, phase):
            # No purge definer is owed yet: a later phase's, or one whose module has not reached
            # its landing revision (the guard's landing rule, rules.md 15; oaf-api#25). That says
            # nothing about rows, though -- m09_orchestrator's thin-slice tables, M5's connections
            # and M6's agents were there long before their purges (oaf-api#372), and a database
            # below those purges' revisions still has them. So the module is passed
            # over only when it holds **no** row of this tenant; one that does stops the tenant
            # before A26, as any failed step does, and it stays claimed for a later run.
            if not await _holds_rows(conn, schema, tenant):
                return "later_phase"
            raise PurgeNotCovered(
                f"{schema} holds rows for the tenant and its phase {phase} purge_tenant_rows is "
                "not installed yet; the tenant stays claimed until it is"
            )
        if not (await conn.execute(_SCHEMA, {"schema": schema})).scalar_one():
            return "not_shipped"
    raise PurgeNotCovered(
        f"{schema} exists and its purge_tenant_rows is due at phase {PURGING_MODULES[schema]} "
        "but is not installed; its rows would outlive the tenant"
    )


async def _refuse_unknown_purges(engine: AsyncEngine) -> None:
    async with maintenance_transaction(engine) as conn:
        present = {row[0] for row in (await conn.execute(_ALL_PURGES)).all()}
    unknown = sorted(present - set(PURGE_ORDER))
    if unknown:
        raise PurgeNotCovered(
            f"purge_tenant_rows exists in {unknown}, which the grace-end purge does not call"
        )


async def _holds_rows(conn: AsyncConnection, schema: str, tenant: UUID) -> bool:
    """Whether any table of ``schema`` with a ``tenant_id`` column has a row of ``tenant``.

    Read as the maintenance login, which bypasses row-level security, from the catalogue rather
    than from a list, so a table nobody wrote down is counted. **Fails closed**: a table whose
    ``tenant_id`` this login cannot read counts as holding rows, since "could not look" is not
    "nothing there". The column, not the table: the files-maintenance login holds ``SELECT
    (tenant_id)`` on these tables and nothing wider (oaf-api#402), which is all the read below
    needs, and a table-level check would answer "cannot look" for it.
    ``PURGE_KEEPS`` are the rows kept on purpose past the purge (M18's tombstones, ADR 0006 A6).
    """
    tables = (
        await conn.execute(
            text(
                "SELECT c.oid::regclass::text, has_column_privilege(c.oid, a.attnum, 'SELECT') "
                "FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
                "JOIN pg_attribute a ON a.attrelid = c.oid "
                "AND a.attname = 'tenant_id' AND NOT a.attisdropped "
                "WHERE n.nspname = :schema AND c.relkind IN ('r', 'p') AND NOT c.relispartition "
                "ORDER BY 1"
            ),
            {"schema": schema},
        )
    ).all()
    for table, readable in tables:
        if f"{schema}.{table.rpartition('.')[2]}" in PURGE_KEEPS:
            continue
        if not readable:
            return True
        # ``table`` is the catalogue's own rendering of a relation in a PURGE_ORDER schema.
        held = await conn.execute(
            text(f"SELECT EXISTS (SELECT 1 FROM {table} WHERE tenant_id = :t)"),  # noqa: S608
            {"t": tenant},
        )
        if held.scalar_one():
            return True
    return False


async def _landed(conn: AsyncConnection, schema: str, phase: int) -> bool:
    table = (
        await conn.execute(text("SELECT to_regclass(:t)::text"), {"t": f"{schema}.alembic_version"})
    ).scalar_one()
    heads: list[str] = []
    if table is not None:
        # ``table`` is the catalogue's own rendering of a PURGE_ORDER literal, never input.
        heads = [r[0] for r in (await conn.execute(text(f"SELECT version_num FROM {table}"))).all()]  # noqa: S608
    return module_landed(schema, phase, heads)


def _report(on_step: StepObserver | None, step: PurgeStep) -> None:
    if on_step is not None:
        on_step(step)
